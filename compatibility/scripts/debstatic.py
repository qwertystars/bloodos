#!/usr/bin/env python3
"""Static readers for .deb archives and ELF64 little-endian objects.

Nothing here executes package code: .deb members are read in memory, tar payloads
are read with Python's tarfile, and ELF metadata/symbols are parsed directly from
the byte stream. Maintainer scripts are never extracted or run.
"""

from __future__ import annotations

import io
import struct
import tarfile

AR_MAGIC = b"!<arch>\n"


class DebFormatError(ValueError):
    pass


def parse_ar(data: bytes) -> dict[str, bytes]:
    """Return member name -> bytes for a Debian ar archive."""
    if not data.startswith(AR_MAGIC):
        raise DebFormatError("not an ar archive")
    pos = len(AR_MAGIC)
    members: dict[str, bytes] = {}
    while pos < len(data):
        if pos + 60 > len(data):
            raise DebFormatError("truncated ar member header")
        header = data[pos:pos + 60]
        if header[58:60] != b"`\n":
            raise DebFormatError("bad ar member magic")
        raw_name = header[0:16].decode("ascii", "strict").rstrip(" ")
        if raw_name.endswith("/"):
            raw_name = raw_name[:-1]
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise DebFormatError("bad ar member size") from exc
        start = pos + 60
        end = start + size
        if end > len(data):
            raise DebFormatError("truncated ar member body")
        if raw_name == "#1" or raw_name.startswith("#1/"):
            # GNU long name extension: name is stored at the start of the body.
            if raw_name == "#1":
                raise DebFormatError("unsupported ar long-name marker")
            name_len = int(raw_name[3:])
            raw_name = data[start:start + name_len].decode("ascii").rstrip("\0")
            body = data[start + name_len:end]
        else:
            body = data[start:end]
        if raw_name in members:
            raise DebFormatError(f"duplicate ar member {raw_name!r}")
        members[raw_name] = body
        pos = end + (size & 1)
    return members


def open_member_tar(member_name: str, data: bytes):
    """Open a compressed/uncompressed tar member as a TarFile."""
    if not member_name.endswith(".tar") and ".tar." not in member_name:
        raise DebFormatError(f"member {member_name!r} is not a tar archive")
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise DebFormatError(f"cannot open {member_name}: {exc}") from exc


def parse_control_text(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8", "strict")
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if not line:
            continue
        if line[:1] in (" ", "\t"):
            if key is None:
                raise DebFormatError("control continuation without field")
            fields[key] += "\n" + line[1:]
        else:
            k, sep, value = line.partition(":")
            if not sep:
                raise DebFormatError(f"malformed control line: {line!r}")
            key = k.strip()
            fields[key] = value.strip()
    return fields


def _cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("utf-8", "replace")


_BINDING = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "UNIQUE"}
_SYMTYPE = {
    0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
    5: "COMMON", 6: "TLS", 10: "IFUNC",
}
_VISIBILITY = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}
_MACHINE = {3: "x86", 62: "x86-64", 183: "aarch64", 243: "riscv64"}
_ELFTYPE = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
_FLAGS = {
    0x1: "ORIGIN", 0x2: "SYMBOLIC", 0x4: "TEXTREL", 0x8: "BIND_NOW",
    0x10: "STATIC_TLS",
}
_FLAGS_1 = {
    0x1: "NOW", 0x2: "GLOBAL", 0x4: "GROUP", 0x8: "NODELETE",
    0x10: "LOADFLTR", 0x20: "INITFIRST", 0x40: "NOOPEN", 0x80: "ORIGIN",
    0x100: "DIRECT", 0x200: "TRANS", 0x400: "INTERPOSE", 0x800: "NODEFLIB",
    0x1000: "NODUMP", 0x2000: "CONFALT", 0x4000: "ENDFILTEE",
    0x8000: "DISPRELDNE", 0x10000: "DISPRELPND", 0x20000: "NODIRECT",
    0x40000: "IGNMULDEF", 0x80000: "NOKSYMS", 0x100000: "NOHDR",
    0x200000: "EDITED", 0x400000: "NORELOC", 0x800000: "SYMINTPOSE",
    0x1000000: "GLOBAUDIT", 0x2000000: "SINGLETON",
    0x4000000: "STUB", 0x8000000: "PIE",
}


def _flag_names(value: int, table: dict[int, str]) -> list[str]:
    return [name for bit, name in sorted(table.items()) if value & bit]


def parse_elf(data: bytes) -> tuple[dict, list[dict]]:
    """Parse an ELF64 little-endian object into metadata and dynamic symbols."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF object")
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    if ei_class != 2 or ei_data != 1 or ei_version != 1:
        raise ValueError(
            f"unsupported ELF encoding class={ei_class} data={ei_data} version={ei_version}"
        )
    (
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_shentsize != 64 or e_shnum == 0 or e_shoff == 0:
        raise ValueError("unsupported ELF section table")
    if e_shoff + e_shentsize * e_shnum > len(data):
        raise ValueError("truncated ELF section table")
    raw_sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        raw_sections.append({
            "nameoff": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "off": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": sh[8], "entsize": sh[9],
        })
    if e_shstrndx >= len(raw_sections):
        raise ValueError("bad ELF shstrndx")
    shstr = raw_sections[e_shstrndx]
    shstr_data = data[shstr["off"]:shstr["off"] + shstr["size"]]
    for sec in raw_sections:
        sec["name"] = _cstring(shstr_data, sec["nameoff"])
        if sec["type"] != 8 and sec["off"] + sec["size"] > len(data):
            raise ValueError(f"section {sec['name']} outside file")
    by_name = {sec["name"]: sec for sec in raw_sections}
    by_type: dict[int, list[dict]] = {}
    for sec in raw_sections:
        by_type.setdefault(sec["type"], []).append(sec)

    def sec_bytes(sec: dict) -> bytes:
        return data[sec["off"]:sec["off"] + sec["size"]]

    dyn_secs = by_type.get(6, [])
    dynstr_sec = None
    if dyn_secs:
        link = dyn_secs[0]["link"]
        if 0 <= link < len(raw_sections):
            dynstr_sec = raw_sections[link]
    if dynstr_sec is None:
        dynstr_sec = by_name.get(".dynstr")
    dynstr = sec_bytes(dynstr_sec) if dynstr_sec else b""

    soname = None
    needed: list[str] = []
    rpath = None
    runpath = None
    dt_flags = 0
    dt_flags_1 = 0
    if dyn_secs:
        dyn_data = sec_bytes(dyn_secs[0])
        for pos in range(0, len(dyn_data) - 15, 16):
            tag, val = struct.unpack_from("<qQ", dyn_data, pos)
            if tag == 0:
                break
            if tag == 1:
                needed.append(_cstring(dynstr, val))
            elif tag == 14:
                soname = _cstring(dynstr, val)
            elif tag == 15:
                rpath = _cstring(dynstr, val)
            elif tag == 29:
                runpath = _cstring(dynstr, val)
            elif tag == 30:
                dt_flags = val
            elif tag == 0x6ffffffb:
                dt_flags_1 = val

    interpreter = None
    interp_sec = by_name.get(".interp")
    if interp_sec:
        interpreter = sec_bytes(interp_sec).split(b"\0", 1)[0].decode("utf-8", "replace")

    verdef_sec = by_type.get(0x6ffffffd, [None])[0]
    verneed_sec = by_type.get(0x6ffffffe, [None])[0]
    versym_sec = by_type.get(0x6fffffff, [None])[0]

    verdef_map: dict[int, dict] = {}
    if verdef_sec:
        vd_data = sec_bytes(verdef_sec)
        count = verdef_sec["info"]
        pos = 0
        for _ in range(count):
            if pos + 20 > len(vd_data):
                break
            vd_version, vd_flags, vd_ndx, vd_cnt, vd_hash, vd_aux, vd_next = \
                struct.unpack_from("<HHHHIII", vd_data, pos)
            auxpos = pos + vd_aux
            name = None
            aux_names = []
            for _a in range(vd_cnt):
                if auxpos + 8 > len(vd_data):
                    break
                vda_name, vda_next = struct.unpack_from("<II", vd_data, auxpos)
                aux_names.append(_cstring(dynstr, vda_name))
                if auxpos + vda_next <= auxpos:
                    break
                auxpos += vda_next
            if aux_names:
                name = aux_names[0]
            verdef_map[vd_ndx] = {
                "name": name, "flags": vd_flags, "base": bool(vd_flags & 1),
            }
            if vd_next == 0:
                break
            pos += vd_next

    verneed_map: dict[int, dict] = {}
    if verneed_sec:
        vn_data = sec_bytes(verneed_sec)
        count = verneed_sec["info"]
        pos = 0
        for _ in range(count):
            if pos + 16 > len(vn_data):
                break
            vn_version, vn_cnt, vn_file, vn_aux, vn_next = \
                struct.unpack_from("<HHIII", vn_data, pos)
            file_name = _cstring(dynstr, vn_file)
            auxpos = pos + vn_aux
            for _a in range(vn_cnt):
                if auxpos + 16 > len(vn_data):
                    break
                vna_hash, vna_flags, vna_other, vna_name, vna_next = \
                    struct.unpack_from("<IHHII", vn_data, auxpos)
                verneed_map[vna_other] = {
                    "name": _cstring(dynstr, vna_name),
                    "file": file_name,
                    "flags": vna_flags,
                }
                if vna_next == 0:
                    break
                auxpos += vna_next
            if vn_next == 0:
                break
            pos += vn_next

    versym_entries: list[int] = []
    if versym_sec:
        vs_data = sec_bytes(versym_sec)
        for pos in range(0, len(vs_data) - 1, 2):
            versym_entries.append(struct.unpack_from("<H", vs_data, pos)[0])

    symbols: list[dict] = []
    dynsym_sec = by_type.get(11, [None])[0]
    if dynsym_sec:
        ds_data = sec_bytes(dynsym_sec)
        entsize = dynsym_sec["entsize"] or 24
        count = dynsym_sec["size"] // entsize
        symstr = dynstr
        link = dynsym_sec["link"]
        if 0 <= link < len(raw_sections) and raw_sections[link] is not dynstr_sec:
            symstr = sec_bytes(raw_sections[link])
        for idx in range(count):
            off = idx * entsize
            if off + 24 > len(ds_data):
                break
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", ds_data, off)
            name = _cstring(symstr, st_name)
            if not name:
                continue
            binding_code = st_info >> 4
            type_code = st_info & 0xF
            if binding_code == 0:
                continue
            defined = st_shndx != 0
            vis = versym_entries[idx] if idx < len(versym_entries) else 0
            hidden = bool(vis & 0x8000)
            ver_idx = vis & 0x7FFF
            version = None
            version_file = None
            version_source = None
            version_definition_symbol = False
            copy_relocation = False
            vd = verdef_map.get(ver_idx) if defined else None
            if vd and not vd["base"]:
                # SHN_ABS size-0 OBJECT symbols equal to the version name are
                # ELF version-definition markers, not callable public APIs.
                if st_shndx == 0xFFF1 and st_size == 0 and type_code == 1 and name == vd["name"]:
                    version_definition_symbol = True
                else:
                    version = vd["name"]
                    version_source = "verdef"
            else:
                vn = verneed_map.get(ver_idx)
                if vn:
                    version = vn["name"]
                    version_file = vn["file"]
                    version_source = "verneed"
                    if defined:
                        # Defined symbols whose version index is a VERNEED node
                        # are copy relocations for data imported from version_file.
                        copy_relocation = True
            symbols.append({
                "name": name,
                "version": version,
                "version_hidden": hidden,
                "version_file": version_file,
                "version_source": version_source,
                "version_definition_symbol": version_definition_symbol,
                "copy_relocation": copy_relocation,
                "binding": _BINDING.get(binding_code, f"BIND_{binding_code}"),
                "type": _SYMTYPE.get(type_code, f"TYPE_{type_code}"),
                "visibility": _VISIBILITY.get(st_other & 0x3, "UNKNOWN"),
                "defined": defined,
                "size": st_size,
            })

    if e_type == 1:
        elf_classification = "relocatable"
    elif e_type == 2:
        elf_classification = "executable"
    elif e_type == 3 and (dt_flags_1 & 0x08000000):
        elf_classification = "pie-executable"
    elif e_type == 3:
        elf_classification = "shared-object"
    elif e_type == 4:
        elf_classification = "core"
    else:
        elf_classification = "other"

    meta = {
        "elf_class": "ELF64",
        "endianness": "little",
        "machine": _MACHINE.get(e_machine, f"EM_{e_machine}"),
        "machine_code": e_machine,
        "elf_type": _ELFTYPE.get(e_type, f"ET_{e_type}"),
        "elf_classification": elf_classification,
        "entry_point": e_entry,
        "interpreter": interpreter,
        "soname": soname,
        "needed": needed,
        "rpath": rpath,
        "runpath": runpath,
        "dynamic_flags": _flag_names(dt_flags, _FLAGS),
        "dynamic_flags_1": _flag_names(dt_flags_1, _FLAGS_1),
        "has_dynamic_section": bool(dyn_secs),
        "section_count": e_shnum,
        "symbol_count": len(symbols),
        "exported_symbol_count": sum(1 for s in symbols if s["defined"]),
        "imported_symbol_count": sum(1 for s in symbols if not s["defined"]),
    }
    return meta, symbols
