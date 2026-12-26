#!/usr/bin/env python3
"""Safely prepare hash-pinned Ubuntu ELF metadata fixtures without executing package code.

Reads compatibility/debs.lock.json and compatibility/primary/debs/*.deb, verifies every
selected .deb against the lock SHA-256/size, reads the archive and data tarball in memory
with Python stdlib only, verifies the extracted ELF SHA-256/size, and emits deterministic
Blood byte-array constants containing only the header/program-header/interpreter metadata
prefix. No maintainer script is extracted or run; no payload file is written to disk; no
subprocess, os.system, exec, or tarfile.extractall is used.

Usage:
  python3 -B components/elf/scripts/extract_fixtures.py --write
  python3 -B components/elf/scripts/extract_fixtures.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import sys
import tarfile
from pathlib import Path

AR_MAGIC = b"!<arch>\n"
MAX_METADATA_BYTES = 4096
EXPECTED_KEYS = {
    "id", "role", "inventory_id", "deb_path", "deb_sha256", "deb_bytes",
    "payload_path", "elf_sha256", "elf_bytes", "elf_type", "osabi", "entry",
    "interpreter", "interpreter_offset", "metadata_bytes", "phnum",
    "load_segment_count", "max_p_align",
}


class FixtureError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_ar(data: bytes) -> dict[str, bytes]:
    if not data.startswith(AR_MAGIC):
        raise FixtureError("not an ar archive")
    pos = len(AR_MAGIC)
    members: dict[str, bytes] = {}
    while pos < len(data):
        if pos + 60 > len(data):
            raise FixtureError("truncated ar member header")
        header = data[pos:pos + 60]
        if header[58:60] != b"`\n":
            raise FixtureError("bad ar member magic")
        raw_name = header[0:16].decode("ascii", "strict").rstrip(" ")
        if raw_name.endswith("/"):
            raw_name = raw_name[:-1]
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise FixtureError("bad ar member size") from exc
        if size < 0:
            raise FixtureError("negative ar member size")
        start = pos + 60
        end = start + size
        if end > len(data):
            raise FixtureError("truncated ar member body")
        if raw_name == "#1" or raw_name.startswith("#1/"):
            if raw_name == "#1":
                raise FixtureError("unsupported ar long-name marker")
            name_len = int(raw_name[3:])
            if name_len < 0 or start + name_len > end:
                raise FixtureError("bad ar long name")
            raw_name = data[start:start + name_len].decode("ascii").rstrip("\0")
            body = data[start + name_len:end]
        else:
            body = data[start:end]
        if raw_name in members:
            raise FixtureError(f"duplicate ar member {raw_name!r}")
        members[raw_name] = body
        pos = end + (size & 1)
    return members


def extract_payload(deb: bytes, payload_path: str) -> bytes:
    members = parse_ar(deb)
    tar_names = [name for name in members if name.startswith("data.tar")]
    if len(tar_names) != 1:
        raise FixtureError(f"expected one data.tar member, found {tar_names!r}")
    try:
        tar = tarfile.open(fileobj=io.BytesIO(members[tar_names[0]]), mode="r:*")
    except tarfile.TarError as exc:
        raise FixtureError(f"cannot open data tar: {exc}") from exc
    normalized = payload_path.lstrip("/")
    found = None
    with tar:
        for member in tar:
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.lstrip("/")
            if not member.isfile() or name != normalized:
                continue
            if found is not None:
                raise FixtureError(f"duplicate payload member {payload_path!r}")
            handle = tar.extractfile(member)
            if handle is None:
                raise FixtureError(f"cannot read payload {payload_path!r}")
            found = handle.read()
    if found is None:
        raise FixtureError(f"payload missing: {payload_path!r}")
    return found


def parse_elf_metadata(elf: bytes) -> dict:
    if len(elf) < 64 or elf[:4] != b"\x7fELF":
        raise FixtureError("payload is not ELF")
    if elf[4] != 2 or elf[5] != 1 or elf[6] != 1:
        raise FixtureError("payload is not ELF64 little-endian version 1")
    (
        e_type, e_machine, e_version, e_entry, e_phoff, _e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, _e_shentsize, _e_shnum, _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", elf, 16)
    if e_machine != 62 or e_version != 1 or e_ehsize != 64 or e_phentsize != 56:
        raise FixtureError("unexpected ELF64 x86-64 header sizes/ident")
    if e_flags != 0:
        raise FixtureError("unexpected non-zero e_flags")
    if e_phoff < 64 or e_phnum == 0 or e_phnum == 0xFFFF:
        raise FixtureError("bad program-header table")
    if e_phoff > len(elf) or e_phnum * 56 > len(elf) - e_phoff:
        raise FixtureError("program-header table outside file")
    required = max(64, e_phoff + e_phnum * 56)
    interp = None
    interp_off = None
    load_count = 0
    max_align = 1
    for i in range(e_phnum):
        at = e_phoff + i * 56
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", elf, at)
        del p_flags, p_vaddr, p_paddr, p_memsz
        if p_type == 1:
            load_count += 1
            if p_align > max_align:
                max_align = p_align
        elif p_type == 3:
            if interp is not None:
                raise FixtureError("duplicate PT_INTERP")
            if p_filesz < 2 or p_filesz > 256:
                raise FixtureError("bad PT_INTERP size")
            if p_offset > len(elf) or p_filesz > len(elf) - p_offset:
                raise FixtureError("PT_INTERP outside file")
            raw = elf[p_offset:p_offset + p_filesz]
            if raw[-1] != 0 or b"\0" in raw[:-1]:
                raise FixtureError("PT_INTERP is not one NUL-terminated path")
            try:
                interp = raw[:-1].decode("ascii")
            except UnicodeDecodeError as exc:
                raise FixtureError("PT_INTERP is not ASCII") from exc
            interp_off = p_offset
            required = max(required, p_offset + p_filesz)
    if required > MAX_METADATA_BYTES:
        raise FixtureError(f"metadata prefix {required} exceeds bound {MAX_METADATA_BYTES}")
    return {
        "elf_type": {2: "ET_EXEC", 3: "ET_DYN"}.get(e_type, f"ET_{e_type}"),
        "osabi": elf[7],
        "entry": e_entry,
        "interpreter": interp,
        "interpreter_offset": interp_off,
        "metadata_bytes": required,
        "phnum": e_phnum,
        "load_segment_count": load_count,
        "max_p_align": max_align,
    }


def verify_and_extract(root: Path, manifest: list[dict]) -> list[dict]:
    lock_path = root / "compatibility" / "debs.lock.json"
    if not lock_path.is_file():
        raise FixtureError(f"missing pinned compatibility lock: {lock_path}")
    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    lock_by_id = {entry["inventory_id"]: entry for entry in lock_doc.get("packages", [])}
    extracted = []
    seen_ids = set()
    for item in manifest:
        if not isinstance(item, dict) or set(item) != EXPECTED_KEYS:
            raise FixtureError(f"manifest entry has unexpected keys: {sorted(item)}")
        fid = item["id"]
        if fid in seen_ids or not fid or not fid.isalnum():
            raise FixtureError(f"bad or duplicate fixture id {fid!r}")
        seen_ids.add(fid)
        lock_entry = lock_by_id.get(item["inventory_id"])
        if lock_entry is None:
            raise FixtureError(f"{fid}: inventory_id absent from compatibility lock")
        lock_deb_rel = "compatibility/" + lock_entry["deb_path"]
        if item["deb_path"] != lock_deb_rel:
            raise FixtureError(f"{fid}: deb_path does not match lock")
        if item["deb_sha256"] != lock_entry["selected_origin"]["sha256"]:
            raise FixtureError(f"{fid}: deb_sha256 does not match lock selected origin")
        if item["deb_bytes"] != lock_entry["inventory_size_bytes"]:
            raise FixtureError(f"{fid}: deb_bytes does not match lock size")
        deb_path = root / item["deb_path"]
        if not deb_path.is_file():
            raise FixtureError(f"{fid}: pinned deb missing: {deb_path}")
        deb = deb_path.read_bytes()
        if len(deb) != item["deb_bytes"] or sha256(deb) != item["deb_sha256"]:
            raise FixtureError(f"{fid}: deb bytes do not match pinned SHA-256/size")
        elf = extract_payload(deb, item["payload_path"])
        if len(elf) != item["elf_bytes"] or sha256(elf) != item["elf_sha256"]:
            raise FixtureError(f"{fid}: extracted ELF bytes do not match pinned SHA-256/size")
        derived = parse_elf_metadata(elf)
        for key, value in derived.items():
            if item[key] != value:
                raise FixtureError(f"{fid}: manifest {key}={item[key]!r} != derived {value!r}")
        if item["metadata_bytes"] > len(elf):
            raise FixtureError(f"{fid}: metadata prefix beyond ELF")
        prefix = elf[:item["metadata_bytes"]]
        extracted.append({"manifest": item, "prefix": prefix})
    return extracted


def blood_const_name(fid: str) -> str:
    return fid.upper()


def render_blood(extracted: list[dict]) -> str:
    lines = [
        "/// Generated deterministically by components/elf/scripts/extract_fixtures.py.",
        "/// Do not edit by hand. Source bytes are hash-pinned static metadata prefixes",
        "/// from compatibility/primary/debs; no package or guest code was executed.",
        "namespace elf.fixtures;",
        "",
    ]
    for record in extracted:
        item = record["manifest"]
        prefix = record["prefix"]
        cid = blood_const_name(item["id"])
        lines.append(f'pub const {cid}_ID: str = "{item["id"]}";')
        lines.append(f'pub const {cid}_ROLE: str = "{item["role"]}";')
        lines.append(f'pub const {cid}_INVENTORY_ID: str = "{item["inventory_id"]}";')
        lines.append(f'pub const {cid}_DEB_PATH: str = "{item["deb_path"]}";')
        lines.append(f'pub const {cid}_DEB_SHA256: str = "{item["deb_sha256"]}";')
        lines.append(f'pub const {cid}_PAYLOAD_PATH: str = "{item["payload_path"]}";')
        lines.append(f'pub const {cid}_ELF_SHA256: str = "{item["elf_sha256"]}";')
        lines.append(f'pub const {cid}_ELF_TYPE: str = "{item["elf_type"]}";')
        lines.append(f'pub const {cid}_FILE_LEN: u64 = {item["elf_bytes"]}u64;')
        lines.append(f'pub const {cid}_OSABI: u8 = {item["osabi"]}u8;')
        lines.append(f'pub const {cid}_ENTRY: u64 = {item["entry"]}u64;')
        lines.append(f'pub const {cid}_PHNUM: u64 = {item["phnum"]}u64;')
        lines.append(f'pub const {cid}_LOAD_SEGMENT_COUNT: u64 = {item["load_segment_count"]}u64;')
        lines.append(f'pub const {cid}_MAX_P_ALIGN: u64 = {item["max_p_align"]}u64;')
        lines.append(f'pub const {cid}_METADATA_LEN: u64 = {item["metadata_bytes"]}u64;')
        if item["interpreter"] is None:
            lines.append(f'pub const {cid}_HAS_INTERP: bool = false;')
            lines.append(f'pub const {cid}_INTERP: str = "";')
            lines.append(f'pub const {cid}_INTERP_LEN: u64 = 0u64;')
            lines.append(f'pub const {cid}_INTERP_OFFSET: u64 = 0u64;')
        else:
            lines.append(f'pub const {cid}_HAS_INTERP: bool = true;')
            lines.append(f'pub const {cid}_INTERP: str = "{item["interpreter"]}";')
            lines.append(f'pub const {cid}_INTERP_LEN: u64 = {len(item["interpreter"])}u64;')
            lines.append(f'pub const {cid}_INTERP_OFFSET: u64 = {item["interpreter_offset"]}u64;')
        lines.append(f'pub const {cid}_METADATA: [u8; {len(prefix)}] = [')
        for start in range(0, len(prefix), 16):
            chunk = prefix[start:start + 16]
            body = ", ".join(f"0x{b:02x}u8" for b in chunk)
            comma = "," if start + 16 < len(prefix) else ""
            lines.append(f"    {body}{comma}")
        lines.append("];")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="regenerate the Blood fixture source")
    mode.add_argument("--check", action="store_true", help="verify debs and compare generated fixture bytes")
    parser.add_argument("--root", type=Path, default=None, help="repository root override")
    parser.add_argument("--manifest", type=Path, default=None, help="fixture manifest override")
    parser.add_argument("--output", type=Path, default=None, help="Blood fixture output override")
    args = parser.parse_args(argv)
    script_dir = Path(__file__).resolve().parent
    lane = script_dir.parent
    root = args.root.resolve() if args.root else lane.parents[1]
    manifest_path = args.manifest.resolve() if args.manifest else lane / "fixtures" / "examples.json"
    output_path = args.output.resolve() if args.output else lane / "fixtures" / "ubuntu_fixtures.blood"
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("fixtures"), list):
            raise FixtureError("manifest must have schema 1 and a fixtures array")
        extracted = verify_and_extract(root, doc["fixtures"])
        rendered = render_blood(extracted)
    except (FixtureError, OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, tarfile.TarError) as exc:
        print(f"extract_fixtures: {exc}", file=sys.stderr)
        return 1
    if args.write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8", newline="\n")
        for record in extracted:
            item = record["manifest"]
            print(f"wrote {item['id']}: {item['elf_sha256']} prefix={item['metadata_bytes']} bytes")
        print(f"extract_fixtures: wrote {output_path}")
        return 0
    try:
        current = output_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"extract_fixtures: {exc}", file=sys.stderr)
        return 1
    if current != rendered:
        print(f"extract_fixtures: {output_path} is stale; run with --write", file=sys.stderr)
        return 1
    for record in extracted:
        item = record["manifest"]
        print(f"verified {item['id']}: deb={item['deb_sha256']} elf={item['elf_sha256']} prefix={item['metadata_bytes']}")
    print("extract_fixtures: hash-pinned fixtures verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
