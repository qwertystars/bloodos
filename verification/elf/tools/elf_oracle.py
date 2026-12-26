#!/usr/bin/env python3
"""Independent ELF64/amd64 header and load-plan oracle for verification/elf.

This file is verification-lane tooling. It never executes package payloads, maintainer
scripts, extracted binaries, or compiler output. It reads pinned `.deb` bytes and
`compatibility/dist/elf.jsonl.gz` in memory with Python 3.14 stdlib only, independently
re-implements the documented `components/elf` static load-plan rules, verifies the
component's pinned fixtures, and generates/checks the independent Blood conformance
suite.

Usage:
  python3 -B verification/elf/tools/elf_oracle.py --write
  python3 -B verification/elf/tools/elf_oracle.py --check
  python3 -B verification/elf/tools/elf_oracle.py --scan
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VERIF = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "components" / "elf"
GENERATED = VERIF / "tests" / "generated_conformance_tests.blood"

ELF_HEADER_BYTES = 64
PROGRAM_HEADER_BYTES = 56
PAGE_SIZE = 4096
MAX_PROGRAM_HEADERS = 64
MAX_LOAD_SEGMENTS = 16
MAX_INTERPRETER_BYTES = 256
USER_ADDR_LIMIT = 0x0000800000000000
U64_MAX = (1 << 64) - 1
PT_LOAD = 1
PT_INTERP = 3
PF_X = 1
PF_W = 2
PF_R = 4
VALID_SEGMENT_FLAGS = 7
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 62
OSABI_SYSV = 0
OSABI_GNU = 3
MAX_FIXTURE_PREFIX = 4096


class OracleError(ValueError):
    pass


def u16(data: bytes, at: int) -> int:
    return struct.unpack_from("<H", data, at)[0]


def u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def u64(data: bytes, at: int) -> int:
    return struct.unpack_from("<Q", data, at)[0]


def page_down(x: int) -> int:
    return x & ~(PAGE_SIZE - 1) & U64_MAX


def page_up(x: int) -> int | None:
    if x > U64_MAX - (PAGE_SIZE - 1):
        return None
    return (x + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1) & U64_MAX


def is_power_of_two(x: int) -> bool:
    return x != 0 and (x & (x - 1)) == 0


def valid_interp_path(raw: bytes) -> bool:
    if not raw or raw[0] != 0x2F:
        return False
    if any(c < 0x21 or c > 0x7E or c == 0x5C for c in raw):
        return False
    for comp in raw[1:].split(b"/"):
        if comp in (b"", b".", b".."):
            return False
    return True


def _entry_in_exec_file_segment(entry: int, segments: list[dict]) -> bool:
    for seg in segments:
        if (seg["flags"] & PF_X) and seg["file_size"] > 0:
            if seg["vaddr"] <= entry < seg["vaddr"] + seg["file_size"]:
                return True
    return False


def validate(data: bytes, file_len: int) -> tuple[str | None, dict | None]:
    """Return (error_name, None) or (None, plan) for the documented policy.

    Rules are implemented independently from the gABI/psABI fields and the lane's
    documented bounds; this module does not import or call `components/elf`.
    """
    if file_len < ELF_HEADER_BYTES:
        return "TruncatedHeader", None
    if len(data) > file_len:
        return "InvalidFileLength", None
    if len(data) < ELF_HEADER_BYTES:
        return "MetadataTruncated", None
    if data[0:4] != b"\x7fELF":
        return "BadMagic", None
    if data[4] != 2 or data[5] != 1:
        return "NotElf64LittleEndian", None
    if data[6] != 1:
        return "BadIdentVersion", None
    osabi = data[7]
    if osabi not in (OSABI_SYSV, OSABI_GNU):
        return "UnsupportedOsAbi", None
    if data[8] != 0:
        return "UnsupportedOsAbi", None
    if any(b != 0 for b in data[9:16]):
        return "BadIdentVersion", None
    e_type = u16(data, 16)
    if e_type not in (ET_EXEC, ET_DYN):
        return "UnsupportedType", None
    if u16(data, 18) != EM_X86_64:
        return "UnsupportedMachine", None
    if u32(data, 20) != 1:
        return "UnsupportedVersion", None
    entry = u64(data, 24)
    phoff = u64(data, 32)
    if u32(data, 48) != 0:
        return "UnsupportedFlags", None
    if u16(data, 52) != ELF_HEADER_BYTES:
        return "BadHeaderSize", None
    if u16(data, 54) != PROGRAM_HEADER_BYTES:
        return "BadProgramHeaderSize", None
    phnum = u16(data, 56)
    if phnum == 0:
        return "NoLoadSegments", None
    if phnum > MAX_PROGRAM_HEADERS:
        return "TooManyProgramHeaders", None
    if phoff < ELF_HEADER_BYTES:
        return "BadProgramHeaderRange", None
    if phoff > file_len:
        return "BadProgramHeaderRange", None
    ph_bytes = phnum * PROGRAM_HEADER_BYTES
    if ph_bytes > file_len - phoff:
        return "BadProgramHeaderRange", None
    ph_end = phoff + ph_bytes
    if ph_end > len(data):
        return "MetadataTruncated", None

    segments: list[dict] = []
    interp = {"present": False, "file_offset": 0, "length": 0}

    for i in range(phnum):
        at = phoff + i * PROGRAM_HEADER_BYTES
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from("<IIQQ", data, at)
        p_filesz, p_memsz, p_align = struct.unpack_from("<QQQ", data, at + 32)
        if p_type == PT_LOAD:
            if len(segments) >= MAX_LOAD_SEGMENTS:
                return "TooManyLoadSegments", None
            if p_flags & ~VALID_SEGMENT_FLAGS:
                return "BadSegmentPermissions", None
            if (p_flags & PF_W) and (p_flags & PF_X):
                return "WritableExecutableSegment", None
            if p_memsz == 0:
                return "EmptySegment", None
            if p_filesz > p_memsz:
                return "BadSegmentSizes", None
            if p_offset > U64_MAX - p_filesz:
                return "SegmentFileRange", None
            if p_offset + p_filesz > file_len:
                return "SegmentFileRange", None
            if p_vaddr > U64_MAX - p_memsz:
                return "SegmentAddressOverflow", None
            vend = p_vaddr + p_memsz
            if vend > USER_ADDR_LIMIT:
                return "SegmentAddressLimit", None
            if p_align not in (0, 1):
                if not is_power_of_two(p_align):
                    return "BadSegmentAlignment", None
                if p_vaddr % p_align != p_offset % p_align:
                    return "MisalignedSegment", None
            if (p_vaddr & (PAGE_SIZE - 1)) != (p_offset & (PAGE_SIZE - 1)):
                return "MisalignedSegment", None
            if segments and segments[-1]["vaddr"] >= p_vaddr:
                return "UnsortedSegments", None
            segments.append(
                {
                    "file_offset": p_offset,
                    "vaddr": p_vaddr,
                    "file_size": p_filesz,
                    "mem_size": p_memsz,
                    "align": p_align,
                    "flags": p_flags,
                }
            )
        elif p_type == PT_INTERP:
            if interp["present"]:
                return "DuplicateInterpreter", None
            if p_flags & ~VALID_SEGMENT_FLAGS:
                return "BadSegmentPermissions", None
            if not (p_flags & PF_R):
                return "BadSegmentPermissions", None
            if p_filesz < 2 or p_filesz > MAX_INTERPRETER_BYTES or p_memsz != p_filesz:
                return "BadInterpreterSize", None
            if p_offset > U64_MAX - p_filesz:
                return "InterpreterRange", None
            iend = p_offset + p_filesz
            if iend > file_len:
                return "InterpreterRange", None
            if iend > len(data):
                return "MetadataTruncated", None
            if data[iend - 1] != 0:
                return "BadInterpreterPath", None
            raw = data[p_offset : iend - 1]
            if not valid_interp_path(raw):
                return "BadInterpreterPath", None
            interp = {"present": True, "file_offset": p_offset, "length": len(raw)}

    if not segments:
        return "NoLoadSegments", None
    if not any(seg["flags"] & PF_X for seg in segments):
        return "NoExecutableSegment", None

    min_vaddr = min(seg["vaddr"] for seg in segments)
    max_vaddr = max(seg["vaddr"] + seg["mem_size"] for seg in segments)
    total_mem = 0
    for seg in segments:
        if seg["mem_size"] > U64_MAX - total_mem:
            return "SegmentAddressOverflow", None
        total_mem += seg["mem_size"]

    intervals = []
    for seg in segments:
        start = page_down(seg["vaddr"])
        end = page_up(seg["vaddr"] + seg["mem_size"])
        if end is None:
            return "SegmentAddressOverflow", None
        intervals.append((start, end))
    for i in range(len(intervals)):
        for j in range(i + 1, len(intervals)):
            if intervals[i][0] < intervals[j][1] and intervals[j][0] < intervals[i][1]:
                return "OverlappingSegments", None

    has_entry = entry != 0
    if e_type == ET_EXEC:
        if not has_entry:
            return "MissingEntry", None
        if not _entry_in_exec_file_segment(entry, segments):
            return "EntryOutsideSegment", None
    else:
        if interp["present"] and not has_entry:
            return "MissingEntry", None
        if has_entry and not _entry_in_exec_file_segment(entry, segments):
            return "EntryOutsideSegment", None

    span_start = page_down(min_vaddr)
    span_end = page_up(max_vaddr)
    if span_end is None:
        return "SegmentAddressOverflow", None
    return None, {
        "kind": "Dyn" if e_type == ET_DYN else "Exec",
        "osabi": osabi,
        "entry": entry,
        "has_entry": has_entry,
        "interpreter": interp,
        "segment_count": len(segments),
        "segments": segments,
        "min_vaddr": min_vaddr,
        "max_vaddr": max_vaddr,
        "span_start": span_start,
        "span_end": span_end,
        "total_mem_bytes": total_mem,
    }


# ---------------------------------------------------------------------------
# Safe static readers for pinned .deb archives (in-memory only; no extraction).
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_ar(data: bytes) -> dict[str, bytes]:
    if not data.startswith(b"!<arch>\n"):
        raise OracleError("not an ar archive")
    pos = 8
    members: dict[str, bytes] = {}
    while pos < len(data):
        if pos + 60 > len(data):
            raise OracleError("truncated ar member header")
        header = data[pos : pos + 60]
        if header[58:60] != b"`\n":
            raise OracleError("bad ar member magic")
        name = header[:16].decode("ascii").rstrip(" ")
        if name.endswith("/"):
            name = name[:-1]
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise OracleError("bad ar member size") from exc
        if size < 0:
            raise OracleError("negative ar member size")
        start = pos + 60
        end = start + size
        if end > len(data):
            raise OracleError("truncated ar member body")
        if name.startswith("#1/"):
            name_len = int(name[3:])
            if name_len < 0 or start + name_len > end:
                raise OracleError("bad ar long name")
            name = data[start : start + name_len].rstrip(b"\0").decode("ascii")
            body = data[start + name_len : end]
        else:
            body = data[start:end]
        if name in members:
            raise OracleError(f"duplicate ar member {name!r}")
        members[name] = body
        pos = end + (size & 1)
    return members


def read_deb_payloads(deb: bytes, wanted: set[str]) -> dict[str, bytes]:
    members = parse_ar(deb)
    tar_names = [n for n in members if n.startswith("data.tar")]
    if len(tar_names) != 1:
        raise OracleError(f"expected one data.tar member, got {tar_names!r}")
    normalized = {p.lstrip("/") for p in wanted}
    found: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(members[tar_names[0]]), mode="r:*") as tar:
        for member in tar:
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.lstrip("/")
            if name not in normalized or not member.isfile():
                continue
            handle = tar.extractfile(member)
            if handle is None:
                raise OracleError(f"cannot read payload {name!r}")
            if name in found:
                raise OracleError(f"duplicate payload member {name!r}")
            found[name] = handle.read()
    return {"/" + k: v for k, v in found.items()}


def load_lock() -> dict[str, dict]:
    doc = json.loads((ROOT / "compatibility" / "debs.lock.json").read_text(encoding="utf-8"))
    return {entry["inventory_id"]: entry for entry in doc["packages"]}


def read_deb(lock_entry: dict) -> bytes:
    rel = "compatibility/" + lock_entry["deb_path"]
    data = (ROOT / rel).read_bytes()
    if len(data) != lock_entry["inventory_size_bytes"]:
        raise OracleError(f"{lock_entry['inventory_id']}: deb size mismatch")
    if sha256(data) != lock_entry["selected_origin"]["sha256"]:
        raise OracleError(f"{lock_entry['inventory_id']}: deb sha256 mismatch")
    return data


def parse_elf_header_summary(data: bytes) -> dict:
    if len(data) < ELF_HEADER_BYTES or data[:4] != b"\x7fELF":
        raise OracleError("not an ELF64 header")
    return {
        "osabi": data[7],
        "abiversion": data[8],
        "e_type": u16(data, 16),
        "e_machine": u16(data, 18),
        "e_version": u32(data, 20),
        "e_entry": u64(data, 24),
        "e_phoff": u64(data, 32),
        "e_flags": u32(data, 48),
        "e_ehsize": u16(data, 52),
        "e_phentsize": u16(data, 54),
        "e_phnum": u16(data, 56),
    }


def parse_phdrs(data: bytes) -> list[dict]:
    h = parse_elf_header_summary(data)
    if h["e_phnum"] == 0:
        return []
    if h["e_phentsize"] != PROGRAM_HEADER_BYTES:
        raise OracleError("unexpected phentsize")
    phs = []
    for i in range(h["e_phnum"]):
        at = h["e_phoff"] + i * PROGRAM_HEADER_BYTES
        if at + PROGRAM_HEADER_BYTES > len(data):
            raise OracleError("truncated program header table")
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", data, at)
        )
        phs.append(
            {
                "p_type": p_type,
                "p_flags": p_flags,
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
                "p_paddr": p_paddr,
                "p_filesz": p_filesz,
                "p_memsz": p_memsz,
                "p_align": p_align,
            }
        )
    return phs


def metadata_prefix(elf: bytes) -> tuple[bytes, int]:
    h = parse_elf_header_summary(elf)
    required = max(ELF_HEADER_BYTES, h["e_phoff"] + h["e_phnum"] * PROGRAM_HEADER_BYTES)
    for ph in parse_phdrs(elf):
        if ph["p_type"] == PT_INTERP:
            if ph["p_offset"] + ph["p_filesz"] > len(elf):
                raise OracleError("PT_INTERP outside ELF")
            required = max(required, ph["p_offset"] + ph["p_filesz"])
    return elf[:required], required


# ---------------------------------------------------------------------------
# Component pinned-fixture verification (independent of component scripts).
# ---------------------------------------------------------------------------

def fixture_manifest() -> list[dict]:
    doc = json.loads((COMPONENT / "fixtures" / "examples.json").read_text(encoding="utf-8"))
    if set(doc) != {"schema", "fixtures"} or doc["schema"] != 1:
        raise OracleError("bad fixture manifest schema")
    return doc["fixtures"]


def verify_pinned_fixtures() -> list[dict]:
    lock = load_lock()
    fixtures = fixture_manifest()
    extracted = []
    for item in fixtures:
        lk = lock.get(item["inventory_id"])
        if lk is None:
            raise OracleError(f"{item['id']}: missing lock entry")
        if item["deb_path"] != "compatibility/" + lk["deb_path"]:
            raise OracleError(f"{item['id']}: deb path mismatch")
        if item["deb_sha256"] != lk["selected_origin"]["sha256"]:
            raise OracleError(f"{item['id']}: deb sha mismatch")
        if item["deb_bytes"] != lk["inventory_size_bytes"]:
            raise OracleError(f"{item['id']}: deb bytes mismatch")
        deb = read_deb(lk)
        payloads = read_deb_payloads(deb, {item["payload_path"]})
        if item["payload_path"] not in payloads:
            raise OracleError(f"{item['id']}: payload missing")
        elf = payloads[item["payload_path"]]
        if len(elf) != item["elf_bytes"] or sha256(elf) != item["elf_sha256"]:
            raise OracleError(f"{item['id']}: ELF pin mismatch")
        hdr = parse_elf_header_summary(elf)
        phs = parse_phdrs(elf)
        prefix, need = metadata_prefix(elf)
        if need != item["metadata_bytes"] or need > MAX_FIXTURE_PREFIX:
            raise OracleError(f"{item['id']}: metadata length mismatch")
        loads = [p for p in phs if p["p_type"] == PT_LOAD]
        interps = [p for p in phs if p["p_type"] == PT_INTERP]
        interp_path = None
        interp_offset = None
        if interps:
            if len(interps) != 1:
                raise OracleError(f"{item['id']}: duplicate interp")
            ph = interps[0]
            raw = elf[ph["p_offset"] : ph["p_offset"] + ph["p_filesz"]]
            if not raw.endswith(b"\0") or b"\0" in raw[:-1]:
                raise OracleError(f"{item['id']}: bad interp bytes")
            interp_path = raw[:-1].decode("ascii")
            interp_offset = ph["p_offset"]
        derived = {
            "elf_type": {ET_EXEC: "ET_EXEC", ET_DYN: "ET_DYN"}.get(hdr["e_type"], f"ET_{hdr['e_type']}"),
            "osabi": hdr["osabi"],
            "entry": hdr["e_entry"],
            "interpreter": interp_path,
            "interpreter_offset": interp_offset,
            "metadata_bytes": need,
            "phnum": hdr["e_phnum"],
            "load_segment_count": len(loads),
            "max_p_align": max([p["p_align"] for p in loads] or [1]),
        }
        for key, value in derived.items():
            if item[key] != value:
                raise OracleError(f"{item['id']}: manifest {key} mismatch")
        err, plan = validate(prefix, item["elf_bytes"])
        if err is not None:
            raise OracleError(f"{item['id']}: independent oracle refused fixture: {err}")
        extracted.append(
            {
                "id": item["id"],
                "item": item,
                "prefix": prefix,
                "plan": plan,
                "interp_str": interp_path or "",
                "interp_len": len(interp_path or ""),
            }
        )
    return extracted


def _const_scalar(source: str, name: str) -> str:
    m = re.search(rf"pub const {re.escape(name)}: [^=]+ = (.+);", source)
    if not m:
        raise OracleError(f"missing Blood constant {name}")
    return m.group(1).strip()


def _const_bytes(source: str, name: str) -> bytes:
    m = re.search(
        rf"pub const {re.escape(name)}: \[u8; (\d+)\] = \[(.*?)\];",
        source,
        re.DOTALL,
    )
    if not m:
        raise OracleError(f"missing Blood byte array {name}")
    declared = int(m.group(1))
    vals = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", m.group(2))]
    if len(vals) != declared:
        raise OracleError(f"{name}: byte count {len(vals)} != declared {declared}")
    return bytes(vals)


def verify_component_fixture_source(extracted: list[dict]) -> None:
    source = (COMPONENT / "fixtures" / "ubuntu_fixtures.blood").read_text(encoding="utf-8")
    for record in extracted:
        cid = record["id"].upper()
        item = record["item"]
        prefix = record["prefix"]
        arr = _const_bytes(source, f"{cid}_METADATA")
        if arr != prefix:
            raise OracleError(f"{record['id']}: ubuntu_fixtures.blood metadata differs")
        checks = {
            f"{cid}_ID": f'"{item["id"]}"',
            f"{cid}_ROLE": f'"{item["role"]}"',
            f"{cid}_INVENTORY_ID": f'"{item["inventory_id"]}"',
            f"{cid}_DEB_PATH": f'"{item["deb_path"]}"',
            f"{cid}_DEB_SHA256": f'"{item["deb_sha256"]}"',
            f"{cid}_PAYLOAD_PATH": f'"{item["payload_path"]}"',
            f"{cid}_ELF_SHA256": f'"{item["elf_sha256"]}"',
            f"{cid}_ELF_TYPE": f'"{item["elf_type"]}"',
            f"{cid}_FILE_LEN": f'{item["elf_bytes"]}u64',
            f"{cid}_OSABI": f'{item["osabi"]}u8',
            f"{cid}_ENTRY": f'{item["entry"]}u64',
            f"{cid}_PHNUM": f'{item["phnum"]}u64',
            f"{cid}_LOAD_SEGMENT_COUNT": f'{item["load_segment_count"]}u64',
            f"{cid}_MAX_P_ALIGN": f'{item["max_p_align"]}u64',
            f"{cid}_METADATA_LEN": f'{item["metadata_bytes"]}u64',
            f"{cid}_HAS_INTERP": "true" if item["interpreter"] is not None else "false",
            f"{cid}_INTERP": f'"{record["interp_str"]}"',
            f"{cid}_INTERP_LEN": f'{record["interp_len"]}u64',
            f"{cid}_INTERP_OFFSET": f'{item["interpreter_offset"] or 0}u64',
        }
        for name, want in checks.items():
            got = _const_scalar(source, name)
            if got != want:
                raise OracleError(f"{name}: source {got!r} != independent {want!r}")


def scan_all_pinned_elves() -> dict:
    lock = load_lock()
    records = []
    with gzip.open(ROOT / "compatibility" / "dist" / "elf.jsonl.gz", "rt", encoding="utf-8") as handle:
        for line in handle:
            records.append(json.loads(line))
    if not records:
        raise OracleError("empty ELF inventory")
    by_pkg: dict[str, list[dict]] = {}
    for rec in records:
        by_pkg.setdefault(rec["inventory_id"], []).append(rec)

    accepted = refused = 0
    refused_by_error: dict[str, int] = {}
    type_counts = {"ET_EXEC": 0, "ET_DYN": 0, "ET_REL": 0, "other": 0}
    interp_count = 0
    interp_labels = {"with_interp": 0, "no_interp_entry": 0, "no_interp_zero_entry": 0}
    checked = 0
    for inv_id, recs in by_pkg.items():
        lk = lock.get(inv_id)
        if lk is None:
            raise OracleError(f"{inv_id}: missing lock entry")
        deb = read_deb(lk)
        wanted = {r["path"] for r in recs}
        payloads = read_deb_payloads(deb, wanted)
        for rec in recs:
            path = rec["path"]
            if path not in payloads:
                raise OracleError(f"{inv_id}:{path}: payload missing")
            elf = payloads[path]
            if len(elf) != rec["bytes"] or sha256(elf) != rec["sha256"]:
                raise OracleError(f"{inv_id}:{path}: ELF pin mismatch")
            hdr = parse_elf_header_summary(elf)
            derived_type = {2: "ET_EXEC", 3: "ET_DYN", 1: "ET_REL"}.get(hdr["e_type"], f"ET_{hdr['e_type']}")
            if derived_type == "ET_REL":
                rec_type = "REL"
            else:
                rec_type = rec["elf_type"]
            if derived_type in type_counts:
                type_counts[derived_type] += 1
            else:
                type_counts["other"] += 1
            if (derived_type == "ET_REL") != (rec_type == "REL"):
                raise OracleError(f"{inv_id}:{path}: ELF type mismatch vs elf.jsonl")
            if hdr["e_machine"] != 62 or hdr["e_version"] != 1:
                raise OracleError(f"{inv_id}:{path}: unexpected machine/version")
            if hdr["e_entry"] != rec["entry_point"]:
                raise OracleError(f"{inv_id}:{path}: entry mismatch vs elf.jsonl")
            phs = parse_phdrs(elf)
            interps = [p for p in phs if p["p_type"] == PT_INTERP]
            if interps:
                interp_count += 1
                ph = interps[0]
                raw = elf[ph["p_offset"] : ph["p_offset"] + ph["p_filesz"]]
                path_str = raw[:-1].decode("ascii")
                if path_str != rec["interpreter"]:
                    raise OracleError(f"{inv_id}:{path}: interpreter mismatch vs elf.jsonl")
            elif rec["interpreter"] is not None:
                raise OracleError(f"{inv_id}:{path}: expected interpreter missing")
            err, plan = validate(elf, len(elf))
            checked += 1
            if err is None:
                accepted += 1
                if plan["interpreter"]["present"]:
                    interp_labels["with_interp"] += 1
                elif plan["has_entry"]:
                    interp_labels["no_interp_entry"] += 1
                else:
                    interp_labels["no_interp_zero_entry"] += 1
                if plan["kind"] not in ("Exec", "Dyn"):
                    raise OracleError(f"{inv_id}:{path}: bad plan kind")
            else:
                refused += 1
                refused_by_error[err] = refused_by_error.get(err, 0) + 1
                if derived_type != "ET_REL" or err != "UnsupportedType":
                    raise OracleError(f"{inv_id}:{path}: unexpected refusal {err} for {derived_type}")
    expected_refused = type_counts["ET_REL"]
    if refused != expected_refused or accepted + refused != len(records):
        raise OracleError("unexpected pinned ELF refusal accounting")
    return {
        "records": len(records),
        "checked": checked,
        "accepted": accepted,
        "refused": refused,
        "refused_by_error": refused_by_error,
        "types": type_counts,
        "interp_count": interp_count,
        "interp_labels": interp_labels,
    }


# ---------------------------------------------------------------------------
# Synthetic conformance cases (built independently, evaluated by the oracle).
# ---------------------------------------------------------------------------

def put16(b: bytearray, at: int, v: int) -> None:
    struct.pack_into("<H", b, at, v & 0xFFFF)


def put32(b: bytearray, at: int, v: int) -> None:
    struct.pack_into("<I", b, at, v & 0xFFFFFFFF)


def put64(b: bytearray, at: int, v: int) -> None:
    struct.pack_into("<Q", b, at, v & U64_MAX)


def make_image(
    size: int = 512,
    e_type: int = ET_DYN,
    entry: int = 0,
    phnum: int = 0,
    phdr: list[dict] | None = None,
    osabi: int = 0,
    e_phoff: int = 64,
    file_len: int | None = None,
) -> tuple[bytes, int]:
    b = bytearray(size)
    b[0:4] = b"\x7fELF"
    b[4] = 2
    b[5] = 1
    b[6] = 1
    b[7] = osabi
    b[8] = 0
    put16(b, 16, e_type)
    put16(b, 18, EM_X86_64)
    put32(b, 20, 1)
    put64(b, 24, entry)
    put64(b, 32, e_phoff)
    put64(b, 40, 0)
    put32(b, 48, 0)
    put16(b, 52, 64)
    put16(b, 54, 56)
    put16(b, 56, phnum or len(phdr or []))
    put16(b, 58, 64)
    put16(b, 60, 0)
    put16(b, 62, 0)
    for i, p in enumerate(phdr or []):
        at = e_phoff + i * 56
        put32(b, at, p.get("type", PT_LOAD))
        put32(b, at + 4, p.get("flags", PF_R))
        put64(b, at + 8, p.get("offset", 0))
        put64(b, at + 16, p.get("vaddr", 0))
        put64(b, at + 24, p.get("paddr", 0))
        put64(b, at + 32, p.get("filesz", 0x100))
        put64(b, at + 40, p.get("memsz", p.get("filesz", 0x100)))
        put64(b, at + 48, p.get("align", 0x1000))
    return bytes(b), (file_len if file_len is not None else max(size, 0x4000))


def put_path(b: bytearray, at: int, path: bytes) -> tuple[int, int]:
    b[at : at + len(path)] = path
    b[at + len(path)] = 0
    return at, len(path) + 1


def valid_exec(**overrides) -> tuple[bytes, int]:
    ph = [
        {"flags": PF_R, "offset": 0x1000, "vaddr": 0x400000, "filesz": 0x100, "memsz": 0x100},
        {"flags": PF_R | PF_X, "offset": 0x2000, "vaddr": 0x401000, "filesz": 0x100, "memsz": 0x200},
    ]
    ph[0].update(overrides.get("seg0", {}))
    ph[1].update(overrides.get("seg1", {}))
    b, fl = make_image(
        size=0x400,
        e_type=overrides.get("e_type", ET_EXEC),
        entry=overrides.get("entry", 0x401000),
        phdr=ph,
        osabi=overrides.get("osabi", 0),
    )
    return b, fl


def valid_shared(**overrides) -> tuple[bytes, int]:
    ph = [
        {"flags": PF_R, "offset": 0, "vaddr": 0, "filesz": 0x100, "memsz": 0x100},
        {"flags": PF_R | PF_X, "offset": 0x1000, "vaddr": 0x1000, "filesz": 0x100, "memsz": 0x200},
    ]
    ph[0].update(overrides.get("seg0", {}))
    ph[1].update(overrides.get("seg1", {}))
    return make_image(
        size=0x400,
        e_type=overrides.get("e_type", ET_DYN),
        entry=overrides.get("entry", 0),
        phdr=ph,
        osabi=overrides.get("osabi", 0),
    )


def valid_pie(path: bytes = b"/lib64/ld-linux-x86-64.so.2", **overrides) -> tuple[bytes, int]:
    b = bytearray(0x800)
    put16(b, 16, overrides.get("e_type", ET_DYN))
    put16(b, 18, EM_X86_64)
    put32(b, 20, 1)
    put64(b, 24, overrides.get("entry", 0x1050))
    put64(b, 32, 64)
    put32(b, 48, 0)
    put16(b, 52, 64)
    put16(b, 54, 56)
    put16(b, 56, 3)
    put16(b, 58, 64)
    b[0:4] = b"\x7fELF"
    b[4:7] = bytes([2, 1, 1])
    b[7] = overrides.get("osabi", 0)
    off, plen = put_path(b, 0x200, path)
    # phdr 0 PT_INTERP
    at = 64
    put32(b, at, PT_INTERP)
    put32(b, at + 4, PF_R)
    put64(b, at + 8, off)
    put64(b, at + 16, off)
    put64(b, at + 32, plen)
    put64(b, at + 40, plen)
    put64(b, at + 48, 1)
    # phdr 1/2 PT_LOAD
    def load(idx: int, flags: int, offset: int, vaddr: int, filesz: int, memsz: int, align: int = 0x1000):
        a = 64 + idx * 56
        put32(b, a, PT_LOAD)
        put32(b, a + 4, flags)
        put64(b, a + 8, offset)
        put64(b, a + 16, vaddr)
        put64(b, a + 32, filesz)
        put64(b, a + 40, memsz)
        put64(b, a + 48, align)

    load(1, PF_R, 0, 0, 0x100, 0x100)
    load(2, PF_R | PF_X, 0x1000, 0x1000, 0x100, 0x200)
    return bytes(b), overrides.get("file_len", 0x4000)


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(cid: str, category: str, data: bytes, file_len: int | None = None, note: str = ""):
        fl = len(data) if file_len is None else file_len
        err, plan = validate(data, fl)
        cases.append(
            {
                "id": cid,
                "category": category,
                "data": data,
                "file_len": fl,
                "error": err,
                "plan": plan,
                "note": note,
            }
        )

    # Classification and basic plan construction.
    b, fl = valid_exec()
    add("exec_minimal_success", "classification", b, fl)
    b, fl = valid_shared()
    add("shared_zero_entry_success", "classification", b, fl)
    b, fl = valid_shared(entry=0x1050)
    add("shared_nonzero_entry_success", "classification", b, fl)
    b, fl = valid_pie()
    add("pie_with_interp_success", "classification", b, fl)
    b, fl = valid_pie(path=b"/lib64/ld-linux-x86-64.so.2", osabi=OSABI_GNU)
    add("pie_gnu_osabi_success", "classification", b, fl)
    for cid, e_type in (
        ("class_rel_rejected", 1),
        ("class_core_rejected", 4),
        ("class_exec_script_rejected", 0x7FFF),
    ):
        b, fl = make_image(e_type=e_type, phdr=[{"flags": PF_R | PF_X}])
        add(cid, "classification", b, fl)
    b, fl = make_image(e_type=ET_EXEC, entry=0x1000, phdr=[{"flags": PF_R | PF_X, "offset": 0, "vaddr": 0, "filesz": 0x100}])
    add("exec_missing_entry", "classification", b, fl)
    b, fl = valid_pie()
    b = bytearray(b)
    put64(b, 24, 0)
    add("pie_missing_entry_with_interp", "classification", bytes(b), fl)

    # Header/ident/machine/version/size controls.
    base, fl = valid_shared()

    def mutated(mutator, cid: str, category: str = "header"):
        x = bytearray(base)
        mutator(x)
        add(cid, category, bytes(x), fl)

    mutated(lambda x: x.__setitem__(0, 0), "hdr_bad_magic")
    mutated(lambda x: x.__setitem__(4, 1), "hdr_elf32_rejected")
    mutated(lambda x: x.__setitem__(5, 2), "hdr_big_endian_rejected")
    mutated(lambda x: x.__setitem__(6, 0), "hdr_ident_version_rejected")
    mutated(lambda x: x.__setitem__(7, 1), "hdr_osabi_hpux_rejected")
    mutated(lambda x: x.__setitem__(8, 1), "hdr_abiversion_nonzero_rejected")
    mutated(lambda x: x.__setitem__(9, 1), "hdr_pad_nonzero_rejected")
    mutated(lambda x: put16(x, 18, 183), "hdr_aarch64_rejected")
    mutated(lambda x: put16(x, 18, 3), "hdr_i386_rejected")
    mutated(lambda x: put32(x, 20, 2), "hdr_version_2_rejected")
    mutated(lambda x: put32(x, 48, 1), "hdr_flags_nonzero_rejected")
    mutated(lambda x: put16(x, 52, 63), "hdr_ehsize_rejected")
    mutated(lambda x: put16(x, 54, 55), "hdr_phentsize_rejected")
    mutated(lambda x: put16(x, 56, 0), "hdr_phnum_zero_rejected")
    mutated(lambda x: put16(x, 56, 65), "hdr_phnum_65_rejected")
    mutated(lambda x: put16(x, 56, 0xFFFF), "hdr_phnum_pnxnum_rejected")
    mutated(lambda x: put64(x, 32, 0), "hdr_phoff_zero_rejected")
    mutated(lambda x: put64(x, 32, 63), "hdr_phoff_63_rejected")
    mutated(lambda x: put64(x, 32, 0x4000), "hdr_phoff_at_filelen_rejected")
    mutated(lambda x: put64(x, 32, 0x3FF0), "hdr_phoff_table_past_filelen_rejected")
    mutated(lambda x: put64(x, 32, 0x3E8), "hdr_phoff_table_past_prefix_rejected")
    mutated(lambda x: put64(x, 32, U64_MAX), "hdr_phoff_u64max_rejected")
    # Bounds and truncation.
    add("bounds_filelen_lt_header", "bounds", base, 63)
    add("bounds_bytes_longer_than_filelen", "bounds", base, 128)
    add("bounds_prefix_truncated_header", "bounds", base[:32], fl)
    add("bounds_prefix_truncated_phdr", "bounds", base[:120], fl)
    b, fl3 = make_image(
        size=0x400,
        e_type=ET_DYN,
        phdr=[{"flags": PF_R | PF_X, "offset": 0, "vaddr": 0, "filesz": 0x100, "memsz": 0x100}],
        e_phoff=0x200,
    )
    add("bounds_prefix_truncated_phoff", "bounds", b[:0x180], 0x4000)
    # Unknown program header types are ignored.
    b, fl2 = make_image(e_type=ET_DYN, phdr=[{"type": 4, "flags": PF_R, "offset": 0, "vaddr": 0, "filesz": 0, "memsz": 0}])
    add("phdr_note_only_no_load", "bounds", b, fl2)
    b, fl2 = make_image(
        e_type=ET_DYN,
        phdr=[
            {"type": 4, "flags": PF_R, "offset": 0, "vaddr": 0, "filesz": 0, "memsz": 0},
            {"type": PT_LOAD, "flags": PF_R | PF_X, "offset": 0, "vaddr": 0, "filesz": 0x100, "memsz": 0x100},
        ],
    )
    add("phdr_note_ignored_with_load", "bounds", b, fl2)
    # More than 16 PT_LOADs.
    ph = [
        {"flags": PF_R | PF_X, "offset": i * 0x1000, "vaddr": i * 0x1000, "filesz": 0x10, "memsz": 0x10}
        for i in range(17)
    ]
    b, fl2 = make_image(size=0x400, e_type=ET_DYN, phdr=ph, file_len=0x20000)
    add("bounds_17_loads_rejected", "bounds", b, fl2)

    # Segment permission, size, range, address, overflow controls.
    b, fl2 = valid_shared(seg1={"flags": PF_R | PF_W})
    add("perm_no_exec_segment_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg1={"flags": PF_R | PF_X | PF_W})
    add("perm_wx_segment_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"flags": 8})
    add("perm_unknown_flag_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"memsz": 0, "filesz": 0})
    add("seg_zero_memsz_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"filesz": 0x200, "memsz": 0x100})
    add("seg_filesz_gt_memsz_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"filesz": 0x100, "memsz": 0x200, "offset": 0x3F80})
    add("seg_file_past_filelen_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"filesz": 0x100, "offset": U64_MAX - 0x10})
    add("seg_file_offset_overflow_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"vaddr": U64_MAX - 0x10, "offset": 0, "memsz": 0x100, "filesz": 0x100})
    add("seg_vaddr_overflow_rejected", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"vaddr": USER_ADDR_LIMIT - 0x100, "offset": 0, "memsz": 0x101, "filesz": 0x100})
    add("seg_vaddr_limit_exceeded_rejected", "segments", b, fl2)
    b, fl2 = make_image(
        e_type=ET_EXEC,
        entry=USER_ADDR_LIMIT - 0x100,
        phdr=[{"flags": PF_R | PF_X, "offset": 0xF00, "vaddr": USER_ADDR_LIMIT - 0x100, "filesz": 0x100, "memsz": 0x100}],
        file_len=0x4000,
    )
    add("seg_vaddr_exact_limit_success", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"offset": 0, "filesz": 0, "memsz": 0x100, "vaddr": 0})
    add("seg_bss_only_allowed", "segments", b, fl2)
    b, fl2 = valid_shared(seg0={"flags": PF_W})
    add("perm_write_only_allowed", "segments", b, fl2)

    # Alignment and ordering.
    b, fl2 = valid_shared(seg0={"align": 3})
    add("align_non_power_two_rejected", "alignment", b, fl2)
    b, fl2 = valid_shared(seg0={"align": 0x3000})
    add("align_multiple_bits_rejected", "alignment", b, fl2)
    b, fl2 = valid_shared(seg0={"align": 0})
    add("align_zero_page_congruent_success", "alignment", b, fl2)
    b, fl2 = valid_shared(seg0={"align": 1})
    add("align_one_page_congruent_success", "alignment", b, fl2)
    b, fl2 = valid_shared(seg0={"align": 0, "offset": 0x100, "vaddr": 0x200})
    add("align_page_mismatch_rejected", "alignment", b, fl2)
    b, fl2 = valid_shared(
        seg0={"align": 0x200000, "offset": 0x200000, "vaddr": 0x200000, "filesz": 0x100},
        seg1={"align": 0x200000, "offset": 0x400000, "vaddr": 0x400000},
    )
    add("align_2m_congruent_success", "alignment", b, 0x500000)
    b, fl2 = valid_shared(
        seg0={"align": 0x200000, "offset": 0x200000, "vaddr": 0x400000, "filesz": 0x100},
        seg1={"align": 0x200000, "offset": 0x400000, "vaddr": 0x600000},
    )
    add("align_2m_mismatch_rejected", "alignment", b, 0x500000)
    b, fl2 = valid_shared(seg1={"vaddr": 0, "offset": 0})
    add("order_unsorted_rejected", "alignment", b, fl2)
    # Page W^X: two exact-disjoint ranges sharing one page.
    b, fl2 = make_image(
        e_type=ET_DYN,
        phdr=[
            {"flags": PF_R, "offset": 0x1000, "vaddr": 0x1000, "filesz": 0x80, "memsz": 0x80},
            {"flags": PF_R | PF_X, "offset": 0x1C00, "vaddr": 0x1C00, "filesz": 0x40, "memsz": 0x40},
        ],
    )
    add("wx_same_page_disjoint_rejected", "alignment", b, fl2)
    b, fl2 = make_image(
        e_type=ET_DYN,
        phdr=[
            {"flags": PF_R | PF_W, "offset": 0x0, "vaddr": 0x0, "filesz": 0x100, "memsz": 0x100},
            {"flags": PF_R | PF_X, "offset": 0x1000, "vaddr": 0x1000, "filesz": 0x100, "memsz": 0x100},
        ],
        file_len=0x2000,
    )
    add("wx_adjacent_pages_success", "alignment", b, fl2)
    b, fl2 = make_image(
        e_type=ET_DYN,
        phdr=[
            {"flags": PF_R | PF_W, "offset": 0x0, "vaddr": 0x0, "filesz": 0x100, "memsz": 0x2001},
            {"flags": PF_R | PF_X, "offset": 0x2000, "vaddr": 0x2000, "filesz": 0x100, "memsz": 0x100},
        ],
        file_len=0x4000,
    )
    add("wx_bss_page_overlap_rejected", "alignment", b, fl2)

    # Entry semantics.
    b, fl2 = valid_exec(entry=0x401180)
    add("entry_in_bss_rejected", "entry", b, fl2)
    b, fl2 = valid_exec(entry=0x400010)
    add("entry_in_nonexec_segment_rejected", "entry", b, fl2)
    b, fl2 = valid_exec(entry=0x402000)
    add("entry_outside_all_segments_rejected", "entry", b, fl2)
    b, fl2 = valid_exec(entry=0x4010FF)
    add("entry_last_file_byte_success", "entry", b, fl2)
    b, fl2 = valid_exec(entry=0x401100)
    add("entry_exact_file_end_rejected", "entry", b, fl2)
    b, fl2 = valid_shared(entry=0x1000)
    add("entry_exact_exec_vaddr_success", "entry", b, fl2)
    b, fl2 = valid_pie(entry=0x2000)
    add("pie_entry_outside_exec_rejected", "entry", b, fl2)

    # Interpreter syntax, size, flags, range, duplicates.
    for cid, path in (
        ("interp_simple_absolute_success", b"/a"),
        ("interp_dotted_name_success", b"/usr/lib/ld-linux-x86-64.so.2"),
        ("interp_three_dots_component_success", b"/.../ld.so"),
        ("interp_relative_rejected", b"lib64/ld.so"),
        ("interp_empty_path_rejected", b""),
        ("interp_dot_component_rejected", b"/lib/./ld.so"),
        ("interp_dotdot_component_rejected", b"/lib/../ld.so"),
        ("interp_double_slash_rejected", b"/lib//ld.so"),
        ("interp_trailing_slash_rejected", b"/lib/ld.so/"),
        ("interp_space_rejected", b"/lib/ld so"),
        ("interp_tab_rejected", b"/lib/ld\tso"),
        ("interp_del_rejected", b"/lib/ld\x7fso"),
        ("interp_high_byte_rejected", b"/lib/\x80ld.so"),
        ("interp_backslash_rejected", b"/lib\\ld.so"),
        ("interp_percent_semicolon_success", b"/lib/ld;%20.so"),
    ):
        b, fl2 = valid_pie(path=path)
        add(cid, "interpreter", b, fl2)
    # 255-byte path is the maximum (filesz 256); 256-byte path is too large (filesz 257).
    long_ok = b"/" + b"a" * 254
    assert len(long_ok) == 255
    b, fl2 = valid_pie(path=long_ok)
    add("interp_max_255_path_success", "interpreter", b, fl2)
    long_bad = b"/" + b"a" * 255
    assert len(long_bad) == 256
    b, fl2 = valid_pie(path=long_bad)
    add("interp_256_path_rejected", "interpreter", b, fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    # path at 0x200: replace NUL terminator with 'x'
    x[0x202] = ord("x")
    add("interp_missing_nul_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/abc")
    x = bytearray(b)
    x[0x202] = 0
    add("interp_embedded_nul_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put32(x, 64 + 4, 0)
    add("interp_no_read_flag_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put32(x, 64 + 4, 8)
    add("interp_unknown_flag_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put64(x, 64 + 40, 4)
    add("interp_memsz_ne_filesz_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put64(x, 64 + 8, 0x3FF0)
    put64(x, 64 + 32, 0x20)
    put64(x, 64 + 40, 0x20)
    add("interp_past_filelen_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put64(x, 64 + 8, U64_MAX - 2)
    add("interp_offset_overflow_rejected", "interpreter", bytes(x), fl2)
    b, fl2 = valid_pie(path=b"/a")
    x = bytearray(b)
    put64(x, 64 + 8, 0x1000)
    put64(x, 64 + 32, 4)
    put64(x, 64 + 40, 4)
    add("interp_past_prefix_rejected", "interpreter", bytes(x), fl2)
    # Duplicate PT_INTERP: add a fourth phdr to an image with room.
    b = bytearray(0x800)
    base_pie, _ = valid_pie(path=b"/a")
    b[:] = base_pie
    put16(b, 56, 4)
    a = 64 + 3 * 56
    put32(b, a, PT_INTERP)
    put32(b, a + 4, PF_R)
    put64(b, a + 8, 0x200)
    put64(b, a + 16, 0x200)
    put64(b, a + 32, 3)
    put64(b, a + 40, 3)
    put64(b, a + 48, 1)
    add("interp_duplicate_rejected", "interpreter", bytes(b), 0x4000)

    # Metadata-prefix behavior: payload bytes beyond prefix but within file_len are
    # accepted for PT_LOAD; interpreter bytes beyond prefix are refused as truncated.
    b, fl2 = valid_shared()
    add("prefix_only_valid_loads_success", "bounds", b, 0x4000)
    b, fl2 = valid_pie(path=b"/a")
    add("prefix_short_interp_truncated", "bounds", b[:0x202], fl2)
    return cases


def blood_enum_error(name: str) -> str:
    return f"elf.ElfError.{name}"


def render_generated(cases: list[dict], pinned: list[dict]) -> str:
    lines = [
        "/// Generated deterministically by verification/elf/tools/elf_oracle.py.",
        "/// Do not edit by hand. Expected results come from the independent Python ABI",
        "/// oracle, not from components/elf. Host-process Blood VM tests only; no guest",
        "/// loader, mapping, relocation, or package-code execution is claimed.",
        "namespace elf.generated;",
        "",
        "priv fn expect_err(bytes: [u8], file_len: u64, want: elf.ElfError) {",
        "    match (try elf.LoadPlan.validate(bytes, file_len)) {",
        "        .Ok(_) => assert false,",
        "        .Err(got) => assert got == want,",
        "    }",
        "}",
        "",
        "priv fn expect_plan(bytes: [u8], file_len: u64, want_kind: elf.ElfKind, want_osabi: u8, want_entry: u64, want_has_entry: bool, want_interp: bool, want_interp_offset: u64, want_interp_len: u64, want_count: u64, want_min: u64, want_max: u64, want_span_start: u64, want_span_end: u64, want_total: u64) {",
        "    match (try elf.LoadPlan.validate(bytes, file_len)) {",
        "        .Ok(plan) => {",
        "            assert plan.kind == want_kind",
        "            assert plan.osabi == want_osabi",
        "            assert plan.entry == want_entry",
        "            assert plan.has_entry == want_has_entry",
        "            assert plan.interpreter.present == want_interp",
        "            assert plan.interpreter.file_offset == want_interp_offset",
        "            assert plan.interpreter.length == want_interp_len",
        "            assert plan.segment_count == want_count",
        "            assert plan.min_vaddr == want_min",
        "            assert plan.max_vaddr == want_max",
        "            assert plan.span_start == want_span_start",
        "            assert plan.span_end == want_span_end",
        "            assert plan.total_mem_bytes == want_total",
        "        },",
        "        .Err(_) => assert false,",
        "    }",
        "}",
        "",
    ]

    # Emit byte arrays as private constants.
    for case in cases:
        data = case["data"]
        lines.append(f"priv const C_{case['id'].upper()}: [u8; {len(data)}] = [")
        for start in range(0, len(data), 16):
            chunk = data[start : start + 16]
            body = ", ".join(f"0x{b:02x}u8" for b in chunk)
            comma = "," if start + 16 < len(data) else ""
            lines.append(f"    {body}{comma}")
        lines.append("];")
        lines.append("")

    # Group synthetic cases by category.
    category_titles = {
        "classification": "classification and container semantics",
        "header": "header and ident controls",
        "bounds": "bounds and truncation controls",
        "segments": "segment ranges, permissions, and overflow controls",
        "alignment": "alignment, ordering, and page-level W^X controls",
        "entry": "entry-point semantics",
        "interpreter": "interpreter semantics, ranges, and path syntax",
    }
    for category, title in category_titles.items():
        subset = [c for c in cases if c["category"] == category]
        if not subset:
            continue
        lines.append(f'test "independent oracle: synthetic {title}" {{')
        for case in subset:
            cname = f"C_{case['id'].upper()}"
            if case["error"] is not None:
                lines.append(f"    expect_err({cname}, {case['file_len']}u64, {blood_enum_error(case['error'])})")
            else:
                p = case["plan"]
                kind = "elf.ElfKind.Dyn" if p["kind"] == "Dyn" else "elf.ElfKind.Exec"
                interp = p["interpreter"]
                lines.append(
                    f"    expect_plan({cname}, {case['file_len']}u64, {kind}, {p['osabi']}u8, {p['entry']}u64, "
                    f"{'true' if p['has_entry'] else 'false'}, {'true' if interp['present'] else 'false'}, "
                    f"{interp['file_offset']}u64, {interp['length']}u64, {p['segment_count']}u64, "
                    f"{p['min_vaddr']}u64, {p['max_vaddr']}u64, {p['span_start']}u64, {p['span_end']}u64, "
                    f"{p['total_mem_bytes']}u64)"
                )
            # Assert segment fields for success cases in a separate direct match.
            if case["error"] is None:
                p = case["plan"]
                lines.append(f"    match (try elf.LoadPlan.validate({cname}, {case['file_len']}u64)) {{")
                lines.append("        .Ok(plan) => {")
                for idx, seg in enumerate(p["segments"]):
                    lines.append(
                        f"            assert plan.segments[{idx}].file_offset == {seg['file_offset']}u64"
                        f" && plan.segments[{idx}].vaddr == {seg['vaddr']}u64"
                        f" && plan.segments[{idx}].file_size == {seg['file_size']}u64"
                        f" && plan.segments[{idx}].mem_size == {seg['mem_size']}u64"
                        f" && plan.segments[{idx}].align == {seg['align']}u64"
                        f" && plan.segments[{idx}].flags == {seg['flags']}u32"
                    )
                if p["segment_count"] < 16:
                    lines.append(
                        f"            assert plan.segments[{p['segment_count']}].vaddr == 0u64"
                        f" && plan.segments[{p['segment_count']}].mem_size == 0u64"
                    )
                lines.append("        },")
                lines.append("        .Err(_) => assert false,")
                lines.append("    }")
        lines.append("}")
        lines.append("")

    # Pinned real headers (four component fixtures plus additional Ubuntu examples).
    for idx, record in enumerate(pinned):
        cid = record["id"]
        data = record["prefix"]
        p = record["plan"]
        lines.append(f"priv const R_{cid.upper()}: [u8; {len(data)}] = [")
        for start in range(0, len(data), 16):
            chunk = data[start : start + 16]
            body = ", ".join(f"0x{b:02x}u8" for b in chunk)
            comma = "," if start + 16 < len(data) else ""
            lines.append(f"    {body}{comma}")
        lines.append("];")
        lines.append("")
        lines.append(f'test "independent oracle: pinned {cid} static plan" {{')
        if p is not None:
            kind = "elf.ElfKind.Dyn" if p["kind"] == "Dyn" else "elf.ElfKind.Exec"
            interp = p["interpreter"]
            lines.append(
                f"    // source={record['source']} elf_sha256={record['elf_sha256']}"
            )
            lines.append(
                f"    expect_plan(R_{cid.upper()}, {record['file_len']}u64, {kind}, {p['osabi']}u8, "
                f"{p['entry']}u64, {'true' if p['has_entry'] else 'false'}, "
                f"{'true' if interp['present'] else 'false'}, {interp['file_offset']}u64, "
                f"{interp['length']}u64, {p['segment_count']}u64, {p['min_vaddr']}u64, "
                f"{p['max_vaddr']}u64, {p['span_start']}u64, {p['span_end']}u64, "
                f"{p['total_mem_bytes']}u64)"
            )
            lines.append(f"    match (try elf.LoadPlan.validate(R_{cid.upper()}, {record['file_len']}u64)) {{")
            lines.append("        .Ok(plan) => {")
            for sidx, seg in enumerate(p["segments"]):
                lines.append(
                    f"            assert plan.segments[{sidx}].file_offset == {seg['file_offset']}u64"
                    f" && plan.segments[{sidx}].vaddr == {seg['vaddr']}u64"
                    f" && plan.segments[{sidx}].file_size == {seg['file_size']}u64"
                    f" && plan.segments[{sidx}].mem_size == {seg['mem_size']}u64"
                    f" && plan.segments[{sidx}].align == {seg['align']}u64"
                    f" && plan.segments[{sidx}].flags == {seg['flags']}u32"
                )
            if p["segment_count"] < 16:
                lines.append(
                    f"            assert plan.segments[{p['segment_count']}].vaddr == 0u64"
                )
            lines.append("        },")
            lines.append("        .Err(_) => assert false,")
            lines.append("    }")
        else:
            lines.append(f"    // source={record['source']} elf_sha256={record['elf_sha256']}")
            lines.append(
                f"    expect_err(R_{cid.upper()}, {record['file_len']}u64, {blood_enum_error(record['error'])})"
            )
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


ADDITIONAL_EXAMPLES = [
    ("base_locale_check", "base-files", "/usr/bin/locale-check"),
    ("gnu_gnuls", "gnu-coreutils", "/usr/bin/gnuls"),
    ("systemd_systemd", "systemd", "/usr/lib/systemd/systemd"),
    ("xwayland", "xwayland", "/usr/bin/Xwayland"),
    ("rust_coreutils", "rust-coreutils", "/usr/bin/coreutils"),
    ("libc_ldconfig", "libc-bin", "/usr/sbin/ldconfig"),
    ("libc_ld_linux", "libc6", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
    ("libc_libm", "libc6", "/usr/lib/x86_64-linux-gnu/libm.so.6"),
    ("libssl", "libssl3t64", "/usr/lib/x86_64-linux-gnu/libssl.so.3"),
    ("libsystemd", "libsystemd0", "/usr/lib/x86_64-linux-gnu/libsystemd.so.0.42.0"),
    ("libglib", "libglib2.0-0t64", "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0.8800.0"),
    ("libgcc_s", "libgcc-s1", "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"),
    ("dbus_daemon", "dbus-daemon", "/usr/bin/dbus-daemon"),
    ("pipewire_pw_cli", "pipewire-bin", "/usr/bin/pw-cli"),
    ("libc_crt1_rel", "libc6-dev", "/usr/lib/x86_64-linux-gnu/crt1.o"),
]


def load_component_records() -> list[dict]:
    records = []
    for rec in verify_pinned_fixtures():
        records.append(
            {
                "id": rec["id"],
                "source": rec["item"]["inventory_id"] + ":" + rec["item"]["payload_path"],
                "elf_sha256": rec["item"]["elf_sha256"],
                "file_len": rec["item"]["elf_bytes"],
                "prefix": rec["prefix"],
                "plan": rec["plan"],
                "error": None,
            }
        )
    # Add additional pinned real examples from the compatibility manifest.
    records_by_key = {}
    with gzip.open(ROOT / "compatibility" / "dist" / "elf.jsonl.gz", "rt", encoding="utf-8") as handle:
        for line in handle:
            rec = json.loads(line)
            records_by_key[(rec["package"], rec["path"])] = rec
    lock = load_lock()
    for cid, package, path in ADDITIONAL_EXAMPLES:
        matches = [r for (pkg, p), r in records_by_key.items() if pkg == package and p == path]
        if len(matches) != 1:
            raise OracleError(f"{cid}: expected exactly one inventory record for {package}:{path}")
        rec = matches[0]
        lk = lock.get(rec["inventory_id"])
        if lk is None:
            raise OracleError(f"{cid}: missing lock entry")
        deb = read_deb(lk)
        payloads = read_deb_payloads(deb, {path})
        if path not in payloads:
            raise OracleError(f"{cid}: payload missing")
        elf = payloads[path]
        if len(elf) != rec["bytes"] or sha256(elf) != rec["sha256"]:
            raise OracleError(f"{cid}: ELF pin mismatch")
        prefix, need = metadata_prefix(elf)
        if need > MAX_FIXTURE_PREFIX:
            raise OracleError(f"{cid}: metadata prefix {need} exceeds {MAX_FIXTURE_PREFIX}")
        err, plan = validate(prefix, len(elf))
        records.append(
            {
                "id": cid,
                "source": rec["inventory_id"] + ":" + path,
                "elf_sha256": rec["sha256"],
                "file_len": len(elf),
                "prefix": prefix,
                "plan": plan,
                "error": err,
            }
        )
    # Special pinned libc.so.6: its PT_INTERP is near file end (~2 MiB), beyond the
    # bounded prefix rule, so embed only a 1024-byte prefix and expect MetadataTruncated;
    # the scan_all_pinned_elves() path validates the full pinned image independently.
    libc_match = [r for (pkg, p), r in records_by_key.items() if pkg == "libc6" and p == "/usr/lib/x86_64-linux-gnu/libc.so.6"]
    if len(libc_match) != 1:
        raise OracleError("libc.so.6 inventory record missing")
    rec = libc_match[0]
    lk = lock.get(rec["inventory_id"])
    deb = read_deb(lk)
    payloads = read_deb_payloads(deb, {rec["path"]})
    elf = payloads[rec["path"]]
    if len(elf) != rec["bytes"] or sha256(elf) != rec["sha256"]:
        raise OracleError("libc.so.6 ELF pin mismatch")
    prefix = elf[:1024]
    err, plan = validate(prefix, len(elf))
    if err != "MetadataTruncated":
        raise OracleError(f"expected libc prefix MetadataTruncated, got {err}")
    records.append(
        {
            "id": "libc_so_truncated_prefix",
            "source": rec["inventory_id"] + ":" + rec["path"] + "[:1024]",
            "elf_sha256": rec["sha256"],
            "file_len": len(elf),
            "prefix": prefix,
            "plan": plan,
            "error": err,
        }
    )
    return records


def render_full() -> str:
    return render_generated(build_cases(), load_component_records())


def cmd_check() -> int:
    fixtures = verify_pinned_fixtures()
    verify_component_fixture_source(fixtures)
    print(f"fixture source matches independent extraction: {len(fixtures)} pinned fixtures")
    scan = scan_all_pinned_elves()
    print(
        "pinned ELF scan: checked={checked} records={records} accepted={accepted} refused={refused} "
        "refused_by_error={refused_by_error} types={types} interp={interp_count} labels={interp_labels}".format(
            **scan
        )
    )
    cases = build_cases()
    ok = sum(1 for c in cases if c["error"] is None)
    bad = len(cases) - ok
    print(f"oracle synthetic cases: {len(cases)} (accept={ok}, refuse={bad})")
    expected = render_full()
    current = GENERATED.read_text(encoding="utf-8")
    if current != expected:
        print(f"{GENERATED} is stale; run with --write", file=sys.stderr)
        return 1
    print(f"generated Blood conformance suite current: {GENERATED.relative_to(ROOT)}")
    return 0


def cmd_write() -> int:
    verify_pinned_fixtures()
    cases = build_cases()
    pinned = load_component_records()
    GENERATED.parent.mkdir(parents=True, exist_ok=True)
    GENERATED.write_text(render_generated(cases, pinned), encoding="utf-8", newline="\n")
    print(f"wrote {GENERATED.relative_to(ROOT)}: {len(cases)} synthetic + {len(pinned)} pinned cases")
    return 0


def cmd_scan() -> int:
    fixtures = verify_pinned_fixtures()
    verify_component_fixture_source(fixtures)
    scan = scan_all_pinned_elves()
    print(json.dumps(scan, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--scan", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.write:
            return cmd_write()
        if args.check:
            return cmd_check()
        return cmd_scan()
    except (OracleError, OSError, KeyError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"elf_oracle: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
