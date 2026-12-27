#!/usr/bin/env python3
"""Independent oracle derived from pinned Blood parser/VFS source.

This module is written from the pinned read-only Blood sources
(init_archive.blood and components/vfs/vfs.blood) and the fix lane's
init_vfs.blood, not by importing the fix lane's reference.py. It is a
host-process model only; no compiler, extraction, device, or external scratch.
"""
from __future__ import annotations

MAX_INDEX_ENTRIES = 32
MAX_ARCHIVE_BYTES = 4096
MAX_PATH_BYTES = 128
MAX_NAME_BYTES = 16
MAX_FILE_BYTES = 1024
HEADER_BYTES = 110
NAME_FIELD_MAX_BYTES = 132
ENTRY_ALIGNMENT = 4
MAX_NODES = 64
MAX_HANDLES = 64
MAX_MOUNTS = 8
TRAILER = b"TRAILER!!!"


class ArchiveError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class StageError(Exception):
    def __init__(self, cause: str, code: str):
        super().__init__(f"{cause}.{code}")
        self.cause = cause
        self.code = code


def align4(v: int) -> int:
    return (v + 3) & ~3


def policy_valid(p: dict) -> bool:
    return (
        1 <= p["max_entries"] <= MAX_INDEX_ENTRIES
        and 1 <= p["max_archive_bytes"] <= MAX_ARCHIVE_BYTES
        and 1 <= p["max_path_bytes"] <= MAX_PATH_BYTES
        and 1 <= p["max_name_bytes"] <= MAX_NAME_BYTES
        and p["max_name_bytes"] <= p["max_path_bytes"]
        and 1 <= p["max_file_bytes"] <= MAX_FILE_BYTES
        and p["max_file_bytes"] <= p["max_archive_bytes"]
    )


def default_policy() -> dict:
    return {
        "max_entries": 16,
        "max_archive_bytes": 2048,
        "max_path_bytes": MAX_PATH_BYTES,
        "max_name_bytes": MAX_NAME_BYTES,
        "max_file_bytes": MAX_FILE_BYTES,
        "allow_symlinks": True,
    }


def validate_component(raw: bytes, start: int, length: int) -> None:
    if length == 1 and raw[start] == 46:
        raise ArchiveError("InvalidPath")
    if length == 2 and raw[start] == 46 and raw[start + 1] == 46:
        raise ArchiveError("PathTraversal")


def validate_path(raw: bytes, start: int, length: int,
                  max_path: int, max_name: int) -> None:
    if length == 0:
        raise ArchiveError("EmptyPath")
    if length > max_path:
        raise ArchiveError("PathTooLong")
    if raw[start] == 47:
        raise ArchiveError("AbsolutePath")
    comp_start = 0
    comp_len = 0
    for i in range(length):
        b = raw[start + i]
        if b == 47:
            if comp_len == 0:
                raise ArchiveError("InvalidPath")
            validate_component(raw, start + comp_start, comp_len)
            comp_start = i + 1
            comp_len = 0
        else:
            if b < 32 or b > 126 or b == 92:
                raise ArchiveError("InvalidPath")
            comp_len += 1
            if comp_len > max_name:
                raise ArchiveError("NameTooLong")
    if comp_len == 0:
        raise ArchiveError("InvalidPath")
    validate_component(raw, start + comp_start, comp_len)


def parse_blood(raw: bytes, policy: dict | None = None) -> dict:
    p = default_policy()
    if policy:
        p.update(policy)
    if not policy_valid(p):
        raise ArchiveError("InvalidPolicy")
    if len(raw) == 0:
        raise ArchiveError("EmptyArchive")
    if len(raw) > p["max_archive_bytes"]:
        raise ArchiveError("ArchiveTooLarge")
    if len(raw) < HEADER_BYTES:
        raise ArchiveError("TruncatedHeader")
    entries = []
    offset = 0
    while offset < len(raw):
        if offset % ENTRY_ALIGNMENT != 0:
            raise ArchiveError("MisalignedHeader")
        if offset + HEADER_BYTES > len(raw):
            raise ArchiveError("TruncatedHeader")
        magic = raw[offset:offset + 6]
        if magic == b"070702":
            raise ArchiveError("UnsupportedCrcMagic")
        if magic != b"070701":
            raise ArchiveError("UnsupportedMagic")
        vals = []
        for idx in range(13):
            field = raw[offset + 6 + idx * 8:offset + 14 + idx * 8]
            if len(field) != 8 or any(
                c not in b"0123456789abcdefABCDEF" for c in field
            ):
                raise ArchiveError("InvalidHex")
            vals.append(int(field.decode("ascii"), 16))
        (ino, mode, uid, gid, nlink, mtime, file_size, dev_major, dev_minor,
         rdev_major, rdev_minor, name_size, checksum) = vals
        if checksum != 0:
            raise ArchiveError("NonZeroChecksum")
        if name_size == 0:
            raise ArchiveError("NameSizeZero")
        if name_size > NAME_FIELD_MAX_BYTES:
            raise ArchiveError("NameFieldTooLong")
        name_offset = offset + HEADER_BYTES
        name_end = name_offset + name_size
        if name_end > len(raw):
            raise ArchiveError("TruncatedName")
        data_offset = align4(name_end)
        if data_offset > len(raw):
            raise ArchiveError("TruncatedPadding")
        if raw[name_end - 1] != 0:
            raise ArchiveError("MissingNameNul")
        path_len = 0
        seen_nul = False
        for i in range(name_size):
            b = raw[name_offset + i]
            if not seen_nul:
                if b == 0:
                    path_len = i
                    seen_nul = True
            elif b != 0:
                raise ArchiveError("NameTrailingNonZero")
        if not seen_nul:
            raise ArchiveError("MissingNameNul")
        if path_len == 0:
            raise ArchiveError("EmptyPath")
        for i in range(name_end, data_offset):
            if raw[i] != 0:
                raise ArchiveError("NonZeroNamePadding")
        path = raw[name_offset:name_offset + path_len]
        if path == TRAILER:
            if file_size != 0:
                raise ArchiveError("TrailerHasData")
            for i in range(data_offset, len(raw)):
                if raw[i] != 0:
                    raise ArchiveError("TrailingBytes")
            return {
                "raw": raw,
                "count": len(entries),
                "entries": entries,
                "trailer_offset": offset,
                "end_offset": data_offset,
            }
        if len(entries) >= p["max_entries"]:
            raise ArchiveError("EntryLimit")
        if mode & 0xFFFFFFFFFFFF0000:
            raise ArchiveError("InvalidMode")
        ftype = mode & 0xF000
        if ftype == 0x4000:
            kind = "Directory"
        elif ftype == 0x8000:
            kind = "File"
        elif ftype == 0xA000:
            if not p["allow_symlinks"]:
                raise ArchiveError("SymlinksDisabled")
            kind = "Symlink"
        else:
            raise ArchiveError("UnsupportedType")
        if nlink == 0:
            raise ArchiveError("InvalidNlink")
        if kind != "Directory" and nlink != 1:
            raise ArchiveError("HardLinkUnsupported")
        if kind == "Directory" and file_size != 0:
            raise ArchiveError("DirectoryHasData")
        if kind == "Symlink":
            if file_size == 0:
                raise ArchiveError("InvalidSymlink")
            if file_size > p["max_path_bytes"]:
                raise ArchiveError("PathTooLong")
        if kind == "File" and file_size > p["max_file_bytes"]:
            raise ArchiveError("FileTooLarge")
        data_end = data_offset + file_size
        if data_end > len(raw):
            raise ArchiveError("TruncatedData")
        padded_end = align4(data_end)
        if padded_end > len(raw):
            raise ArchiveError("TruncatedPadding")
        for i in range(data_end, padded_end):
            if raw[i] != 0:
                raise ArchiveError("NonZeroDataPadding")
        validate_path(raw, name_offset, path_len,
                      p["max_path_bytes"], p["max_name_bytes"])
        if kind == "Symlink":
            validate_path(raw, data_offset, file_size,
                          p["max_path_bytes"], p["max_name_bytes"])
        if any(e["path"] == path for e in entries):
            raise ArchiveError("DuplicatePath")
        if b"/" in path:
            parent = path.rsplit(b"/", 1)[0]
            matches = [e for e in entries if e["path"] == parent]
            if not matches:
                raise ArchiveError("MissingParentDirectory")
            if matches[0]["kind"] != "Directory":
                raise ArchiveError("ParentNotDirectory")
        entries.append({
            "kind": kind,
            "path": path,
            "path_len": path_len,
            "name_offset": name_offset,
            "data_offset": data_offset,
            "data_len": file_size,
        })
        offset = padded_end
    raise ArchiveError("MissingTrailer")


def confined_component(raw: bytes, start: int, length: int) -> bool:
    if length == 0 or length > MAX_NAME_BYTES:
        return False
    if length == 1 and raw[start] == 46:
        return False
    if length == 2 and raw[start] == 46 and raw[start + 1] == 46:
        return False
    return True


def confined_path_bytes(raw: bytes, start: int, length: int) -> bool:
    if length == 0 or length > MAX_PATH_BYTES:
        return False
    if start > len(raw) or length > len(raw) - start:
        return False
    if raw[start] == 47:
        return False
    comp_start = 0
    comp_len = 0
    for i in range(length):
        b = raw[start + i]
        if b == 47:
            if comp_len == 0:
                return False
            if not confined_component(raw, start + comp_start, comp_len):
                return False
            comp_start = i + 1
            comp_len = 0
        else:
            if b < 32 or b > 126 or b == 92:
                return False
            comp_len += 1
            if comp_len > MAX_NAME_BYTES:
                return False
    if comp_len == 0:
        return False
    return confined_component(raw, start + comp_start, comp_len)


def parse_hex8_checked(raw: bytes, start: int):
    if start < 0 or start > len(raw) or 8 > len(raw) - start:
        return None
    value = 0
    for i in range(8):
        b = raw[start + i]
        if 48 <= b <= 57:
            value = value * 16 + (b - 48)
        elif 65 <= b <= 70:
            value = value * 16 + (b - 65) + 10
        elif 97 <= b <= 102:
            value = value * 16 + (b - 97) + 10
        else:
            return None
    return value


def trailer_matches_blood(raw: bytes, trailer_offset: int, end_offset: int) -> bool:
    if trailer_offset % ENTRY_ALIGNMENT != 0:
        return False
    if trailer_offset > len(raw) or HEADER_BYTES > len(raw) - trailer_offset:
        return False
    if raw[trailer_offset:trailer_offset + 6] != b"070701":
        return False
    for field in range(13):
        if parse_hex8_checked(raw, trailer_offset + 6 + field * 8) is None:
            return False
    checksum = parse_hex8_checked(raw, trailer_offset + 102)
    if checksum != 0:
        return False
    file_size = parse_hex8_checked(raw, trailer_offset + 54)
    if file_size != 0:
        return False
    name_size = parse_hex8_checked(raw, trailer_offset + 94)
    if name_size is None or name_size < 11 or name_size > NAME_FIELD_MAX_BYTES:
        return False
    name_offset = trailer_offset + HEADER_BYTES
    name_end = name_offset + name_size
    if name_end > len(raw):
        return False
    data_offset = align4(name_end)
    if data_offset != end_offset:
        return False
    if raw[name_end - 1] != 0:
        return False
    if raw[name_offset:name_offset + 10] != TRAILER:
        return False
    if raw[name_offset + 10] != 0:
        return False
    if any(raw[i] != 0 for i in range(name_offset + 11, name_offset + name_size)):
        return False
    if any(raw[i] != 0 for i in range(name_end, data_offset)):
        return False
    return True


def records_match_blood(raw: bytes, index: dict,
                        trailer_content: bool = False) -> bool:
    count = index["count"]
    if count > MAX_INDEX_ENTRIES:
        return False
    if len(raw) > MAX_ARCHIVE_BYTES:
        return False
    trailer_offset = index["trailer_offset"]
    end_offset = index["end_offset"]
    if (trailer_offset >= end_offset
            or trailer_offset + HEADER_BYTES > end_offset
            or end_offset > len(raw)):
        return False
    if trailer_content and not trailer_matches_blood(raw, trailer_offset, end_offset):
        return False
    for i in range(end_offset, len(raw)):
        if raw[i] != 0:
            return False
    for i in range(count):
        entry = index["entries"][i]
        if entry["path_len"] == 0 or entry["path_len"] > MAX_PATH_BYTES:
            return False
        if entry["name_offset"] > len(raw):
            return False
        if entry["path_len"] > len(raw) - entry["name_offset"]:
            return False
        if entry["data_offset"] > len(raw):
            return False
        if entry["data_len"] > len(raw) - entry["data_offset"]:
            return False
        path_bytes = raw[entry["name_offset"]:entry["name_offset"] + entry["path_len"]]
        if path_bytes != entry["path"]:
            return False
        if not confined_path_bytes(raw, entry["name_offset"], entry["path_len"]):
            return False
        if entry["kind"] == "Directory" and entry["data_len"] != 0:
            return False
        if entry["kind"] == "File" and entry["data_len"] > MAX_FILE_BYTES:
            return False
        if entry["kind"] == "Symlink":
            if entry["data_len"] == 0 or entry["data_len"] > MAX_PATH_BYTES:
                return False
            if not confined_path_bytes(raw, entry["data_offset"], entry["data_len"]):
                return False
    return True


def vfs_config_valid(c: dict) -> bool:
    return (
        1 <= c["max_nodes"] <= MAX_NODES
        and 1 <= c["max_handles"] <= MAX_HANDLES
        and 1 <= c["max_mounts"] <= MAX_MOUNTS
    )


def stage_records_blood(raw: bytes, index: dict, owner: int, config: dict,
                        trailer_content: bool = False) -> dict:
    if not records_match_blood(raw, index, trailer_content=trailer_content):
        raise StageError("Adapter", "InvalidRecord")
    if owner == 0:
        raise StageError("Vfs", "InvalidPrincipal")
    if not vfs_config_valid(config):
        raise StageError("Vfs", "InvalidConfig")
    count = index["count"]
    required = 1 + count
    if required > config["max_nodes"]:
        raise StageError("Vfs", "NodeLimit")
    if required > config["max_handles"]:
        raise StageError("Vfs", "HandleLimit")
    nodes = {1: {"id": 1, "generation": 1, "kind": "Directory", "parent": 0,
                 "name": b"", "path": b"", "target": b""}}
    handles = {1: {"id": 1, "generation": 1, "state": "Live", "holder": owner,
                   "node": 1}}
    node_count = 1
    handle_count = 1
    entry_handles = []
    for i in range(count):
        entry = index["entries"][i]
        path = entry["path"]
        if b"/" in path:
            parent_len = path.rfind(b"/")
            parent_path = path[:parent_len]
            slot = None
            for j in range(i):
                if index["entries"][j]["path"] == parent_path:
                    slot = j
                    break
            if slot is None:
                raise StageError("Adapter", "InvalidRecord")
            parent_entry = index["entries"][slot]
            if parent_entry["kind"] != "Directory":
                raise StageError("Adapter", "InvalidRecord")
            parent_handle = entry_handles[slot]
        else:
            parent_handle = handles[1]
        name_start = path.rfind(b"/") + 1
        name_len = len(path) - name_start
        if name_len == 0 or name_len > MAX_NAME_BYTES:
            raise StageError("Adapter", "InvalidRecord")
        name = path[name_start:]
        if any(n["parent"] == parent_handle["node"] and n["name"] == name
               for n in nodes.values()):
            raise StageError("Vfs", "AlreadyExists")
        node_id = len(nodes) + 1
        handle_id = max(handles) + 1
        if entry["kind"] == "Symlink":
            if entry["data_len"] == 0 or entry["data_len"] > MAX_PATH_BYTES:
                raise StageError("Adapter", "InvalidRecord")
            target = bytearray(128)
            for j in range(entry["data_len"]):
                target[j] = raw[entry["data_offset"] + j]
            target = bytes(target[:entry["data_len"]])
            if not confined_path_bytes(target, 0, entry["data_len"]):
                raise StageError("Adapter", "InvalidRecord")
        else:
            target = b""
        nodes[node_id] = {"id": node_id, "generation": 1, "kind": entry["kind"],
                          "parent": parent_handle["node"], "name": name,
                          "path": path, "target": target}
        handles[handle_id] = {"id": handle_id, "generation": 1, "state": "Live",
                              "holder": owner, "node": node_id}
        node_count += 1
        handle_count += 1
        entry_handles.append(handles[handle_id])
    for h in entry_handles:
        h["state"] = "Revoked"
        handle_count -= 1
    if node_count != required or handle_count != 1:
        raise StageError("Adapter", "AuditFailed")
    return {
        "nodes": nodes,
        "handles": handles,
        "node_count": node_count,
        "handle_count": handle_count,
        "mount_count": 1,
        "entries": count,
        "owner": owner,
    }


def stage_archive_blood(raw: bytes, policy: dict | None, owner: int,
                        config: dict, trailer_content: bool = False) -> dict:
    try:
        index = parse_blood(raw, policy)
    except ArchiveError as exc:
        raise StageError("Archive", exc.code) from exc
    return stage_records_blood(raw, index, owner, config,
                               trailer_content=trailer_content)


def default_config() -> dict:
    return {"max_nodes": 8, "max_handles": 8, "max_mounts": 2}
