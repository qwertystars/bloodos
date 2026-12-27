#!/usr/bin/env python3
"""Independent host-process reference model for the newc -> VFS staging adapter.

This is a lightweight Python model of the documented bounded parser contract
and the published host VFS capacity/atomicity rules. It never extracts archive
bytes to the host filesystem, never executes fixture content, and does not
claim to be Blood execution or a booted-OS component.
"""
from __future__ import annotations

import copy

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

MODE_DIRECTORY = 0x4000
MODE_REGULAR = 0x8000
MODE_SYMLINK = 0xA000
MODE_TYPE_MASK = 0xF000
TRAILER = b"TRAILER!!!"

DEFAULT_ARCHIVE_POLICY = {
    "max_entries": 16,
    "max_archive_bytes": 2048,
    "max_path_bytes": MAX_PATH_BYTES,
    "max_name_bytes": MAX_NAME_BYTES,
    "max_file_bytes": MAX_FILE_BYTES,
    "allow_symlinks": True,
}


class ArchiveReject(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class StageReject(Exception):
    def __init__(self, cause: str, code: str):
        super().__init__(f"{cause}.{code}")
        self.cause = cause
        self.code = code


def align4(value: int) -> int:
    return (value + 3) & ~3


def valid_archive_policy(policy: dict) -> bool:
    return (
        1 <= policy["max_entries"] <= MAX_INDEX_ENTRIES
        and 1 <= policy["max_archive_bytes"] <= MAX_ARCHIVE_BYTES
        and 1 <= policy["max_path_bytes"] <= MAX_PATH_BYTES
        and 1 <= policy["max_name_bytes"] <= MAX_NAME_BYTES
        and policy["max_name_bytes"] <= policy["max_path_bytes"]
        and 1 <= policy["max_file_bytes"] <= MAX_FILE_BYTES
        and policy["max_file_bytes"] <= policy["max_archive_bytes"]
    )


def valid_vfs_config(config: dict) -> bool:
    return (
        1 <= config["max_nodes"] <= MAX_NODES
        and 1 <= config["max_handles"] <= MAX_HANDLES
        and 1 <= config["max_mounts"] <= MAX_MOUNTS
    )


def _validate_component(raw: bytes, start: int, length: int) -> None:
    if length == 1 and raw[start] == 46:
        raise ArchiveReject("InvalidPath")
    if length == 2 and raw[start] == 46 and raw[start + 1] == 46:
        raise ArchiveReject("PathTraversal")


def confined_path(raw: bytes, max_path: int, max_name: int) -> None:
    if len(raw) == 0:
        raise ArchiveReject("EmptyPath")
    if len(raw) > max_path:
        raise ArchiveReject("PathTooLong")
    if raw[0] == 47:
        raise ArchiveReject("AbsolutePath")
    comp_start = 0
    comp_len = 0
    for i, byte in enumerate(raw):
        if byte == 47:
            if comp_len == 0:
                raise ArchiveReject("InvalidPath")
            _validate_component(raw, comp_start, comp_len)
            comp_start = i + 1
            comp_len = 0
        else:
            if byte < 32 or byte > 126 or byte == 92:
                raise ArchiveReject("InvalidPath")
            comp_len += 1
            if comp_len > max_name:
                raise ArchiveReject("NameTooLong")
    if comp_len == 0:
        raise ArchiveReject("InvalidPath")
    _validate_component(raw, comp_start, comp_len)


def parse_newc(raw: bytes, policy: dict | None = None) -> dict:
    p = dict(DEFAULT_ARCHIVE_POLICY)
    if policy:
        p.update(policy)
    if not valid_archive_policy(p):
        raise ArchiveReject("InvalidPolicy")
    if len(raw) == 0:
        raise ArchiveReject("EmptyArchive")
    if len(raw) > p["max_archive_bytes"]:
        raise ArchiveReject("ArchiveTooLarge")
    if len(raw) < HEADER_BYTES:
        raise ArchiveReject("TruncatedHeader")
    entries = []
    offset = 0
    while offset < len(raw):
        if offset % ENTRY_ALIGNMENT != 0:
            raise ArchiveReject("MisalignedHeader")
        if offset + HEADER_BYTES > len(raw):
            raise ArchiveReject("TruncatedHeader")
        magic = raw[offset:offset + 6]
        if magic == b"070702":
            raise ArchiveReject("UnsupportedCrcMagic")
        if magic != b"070701":
            raise ArchiveReject("UnsupportedMagic")
        values = []
        for idx in range(13):
            field = raw[offset + 6 + idx * 8:offset + 14 + idx * 8]
            if len(field) != 8 or any(
                c not in b"0123456789abcdefABCDEF" for c in field
            ):
                raise ArchiveReject("InvalidHex")
            values.append(int(field.decode("ascii"), 16))
        (ino, mode, uid, gid, nlink, mtime, file_size, dev_major, dev_minor,
         rdev_major, rdev_minor, name_size, checksum) = values
        _ = (ino, uid, gid, mtime, dev_major, dev_minor, rdev_major, rdev_minor)
        if checksum != 0:
            raise ArchiveReject("NonZeroChecksum")
        if name_size == 0:
            raise ArchiveReject("NameSizeZero")
        if name_size > NAME_FIELD_MAX_BYTES:
            raise ArchiveReject("NameFieldTooLong")
        name_offset = offset + HEADER_BYTES
        name_end = name_offset + name_size
        if name_end > len(raw):
            raise ArchiveReject("TruncatedName")
        data_offset = align4(name_end)
        if data_offset > len(raw):
            raise ArchiveReject("TruncatedPadding")
        if raw[name_end - 1] != 0:
            raise ArchiveReject("MissingNameNul")
        nul = raw[name_offset:name_end].find(b"\0")
        if nul < 0:
            raise ArchiveReject("MissingNameNul")
        if any(b != 0 for b in raw[name_offset + nul:name_end]):
            raise ArchiveReject("NameTrailingNonZero")
        path_len = nul
        if path_len == 0:
            raise ArchiveReject("EmptyPath")
        if any(raw[i] != 0 for i in range(name_end, data_offset)):
            raise ArchiveReject("NonZeroNamePadding")
        path = raw[name_offset:name_offset + path_len]
        if path == TRAILER:
            if file_size != 0:
                raise ArchiveReject("TrailerHasData")
            if any(raw[i] != 0 for i in range(data_offset, len(raw))):
                raise ArchiveReject("TrailingBytes")
            return {
                "raw": raw,
                "count": len(entries),
                "entries": entries,
                "trailer_offset": offset,
                "end_offset": data_offset,
            }
        if len(entries) >= p["max_entries"]:
            raise ArchiveReject("EntryLimit")
        if mode & ~0xFFFF:
            raise ArchiveReject("InvalidMode")
        file_type = mode & MODE_TYPE_MASK
        if file_type == MODE_DIRECTORY:
            kind = "Directory"
        elif file_type == MODE_REGULAR:
            kind = "File"
        elif file_type == MODE_SYMLINK:
            if not p["allow_symlinks"]:
                raise ArchiveReject("SymlinksDisabled")
            kind = "Symlink"
        else:
            raise ArchiveReject("UnsupportedType")
        if nlink == 0:
            raise ArchiveReject("InvalidNlink")
        if kind != "Directory" and nlink != 1:
            raise ArchiveReject("HardLinkUnsupported")
        if kind == "Directory" and file_size != 0:
            raise ArchiveReject("DirectoryHasData")
        if kind == "Symlink":
            if file_size == 0:
                raise ArchiveReject("InvalidSymlink")
            if file_size > p["max_path_bytes"]:
                raise ArchiveReject("PathTooLong")
        if kind == "File" and file_size > p["max_file_bytes"]:
            raise ArchiveReject("FileTooLarge")
        data_end = data_offset + file_size
        if data_end > len(raw):
            raise ArchiveReject("TruncatedData")
        padded_end = align4(data_end)
        if padded_end > len(raw):
            raise ArchiveReject("TruncatedPadding")
        if any(raw[i] != 0 for i in range(data_end, padded_end)):
            raise ArchiveReject("NonZeroDataPadding")
        confined_path(path, p["max_path_bytes"], p["max_name_bytes"])
        if kind == "Symlink":
            confined_path(raw[data_offset:data_end],
                          p["max_path_bytes"], p["max_name_bytes"])
        if any(e["path"] == path for e in entries):
            raise ArchiveReject("DuplicatePath")
        if b"/" in path:
            parent = path.rsplit(b"/", 1)[0]
            matches = [e for e in entries if e["path"] == parent]
            if not matches:
                raise ArchiveReject("MissingParentDirectory")
            if matches[0]["kind"] != "Directory":
                raise ArchiveReject("ParentNotDirectory")
        entries.append({
            "kind": kind,
            "path": path,
            "path_len": path_len,
            "mode": mode,
            "nlink": nlink,
            "header_offset": offset,
            "name_offset": name_offset,
            "name_field_len": name_size,
            "data_offset": data_offset,
            "data_len": file_size,
            "data": raw[data_offset:data_end],
        })
        offset = padded_end
    raise ArchiveReject("MissingTrailer")


def _parse_hex8_checked(raw: bytes, start: int):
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


def trailer_matches(raw: bytes, trailer_offset: int, end_offset: int) -> bool:
    if trailer_offset % ENTRY_ALIGNMENT != 0:
        return False
    if trailer_offset > len(raw) or HEADER_BYTES > len(raw) - trailer_offset:
        return False
    if raw[trailer_offset:trailer_offset + 6] != b"070701":
        return False
    for field in range(13):
        if _parse_hex8_checked(raw, trailer_offset + 6 + field * 8) is None:
            return False
    checksum = _parse_hex8_checked(raw, trailer_offset + 102)
    if checksum != 0:
        return False
    file_size = _parse_hex8_checked(raw, trailer_offset + 54)
    if file_size != 0:
        return False
    name_size = _parse_hex8_checked(raw, trailer_offset + 94)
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


def records_match_archive(raw: bytes, index: dict) -> bool:
    if index.get("count") != len(index.get("entries", [])):
        return False
    if index["count"] > MAX_INDEX_ENTRIES:
        return False
    if len(raw) > MAX_ARCHIVE_BYTES:
        return False
    trailer_offset = index.get("trailer_offset")
    end_offset = index.get("end_offset")
    if not isinstance(trailer_offset, int) or not isinstance(end_offset, int):
        return False
    if (
        trailer_offset < 0
        or end_offset < 0
        or trailer_offset + HEADER_BYTES > end_offset
        or end_offset > len(raw)
    ):
        return False
    if not trailer_matches(raw, trailer_offset, end_offset):
        return False
    if any(raw[i] != 0 for i in range(end_offset, len(raw))):
        return False
    for entry in index["entries"]:
        if entry["kind"] not in ("Directory", "File", "Symlink"):
            return False
        path_len = entry.get("path_len", len(entry["path"]))
        if path_len == 0 or path_len > MAX_PATH_BYTES:
            return False
        if entry["name_offset"] > len(raw) or path_len > len(raw) - entry["name_offset"]:
            return False
        path_slice = raw[entry["name_offset"]:entry["name_offset"] + path_len]
        if path_slice != entry["path"]:
            return False
        try:
            confined_path(path_slice, MAX_PATH_BYTES, MAX_NAME_BYTES)
        except ArchiveReject:
            return False
        if entry["data_offset"] > len(raw) or entry["data_len"] > len(raw) - entry["data_offset"]:
            return False
        if entry["kind"] == "Directory" and entry["data_len"] != 0:
            return False
        if entry["kind"] == "File" and entry["data_len"] > MAX_FILE_BYTES:
            return False
        if entry["kind"] == "Symlink":
            if entry["data_len"] == 0 or entry["data_len"] > MAX_PATH_BYTES:
                return False
            target = raw[entry["data_offset"]:entry["data_offset"] + entry["data_len"]]
            try:
                confined_path(target, MAX_PATH_BYTES, MAX_NAME_BYTES)
            except ArchiveReject:
                return False
    return True


def plan_import(index: dict, config: dict) -> dict:
    counts = {"Directory": 0, "File": 0, "Symlink": 0}
    for entry in index["entries"]:
        counts[entry["kind"]] += 1
    entries = len(index["entries"])
    required_nodes = 1 + entries
    required_handles = 1 + entries
    return {
        "entries": entries,
        "directories": counts["Directory"],
        "files": counts["File"],
        "symlinks": counts["Symlink"],
        "required_nodes": required_nodes,
        "required_handles": required_handles,
        "nodes_fit": required_nodes <= config["max_nodes"],
        "handles_fit": required_handles <= config["max_handles"],
    }


def _audit(state: dict) -> list[str]:
    violations = []
    if not valid_vfs_config(state["config"]):
        violations.append("ConfigInvalid")
    if len(state["nodes"]) != state["node_count"]:
        violations.append("NodeCountMismatch")
    live_handles = [h for h in state["handles"].values() if h["state"] == "Live"]
    if len(live_handles) != state["handle_count"]:
        violations.append("HandleCountMismatch")
    if state["mount_count"] != 1:
        violations.append("MountCountMismatch")
    names = set()
    for node in state["nodes"].values():
        if node["parent"] != 0:
            key = (node["parent"], node["name"])
            if key in names:
                violations.append("DuplicateName")
            names.add(key)
    return violations


def lookup_handle(state: dict, actor: int, handle_id: int, generation: int) -> dict:
    """Mirror published VFS require_handle failures without ambient authority."""
    if actor == 0:
        return {"ok": False, "code": "InvalidPrincipal"}
    if (handle_id < 1 or handle_id > MAX_HANDLES
            or handle_id > state["config"]["max_handles"]):
        return {"ok": False, "code": "StaleHandle"}
    rec = state["handles"].get(handle_id)
    if rec is None or rec["generation"] != generation:
        return {"ok": False, "code": "StaleHandle"}
    if rec["state"] == "Free":
        return {"ok": False, "code": "StaleHandle"}
    if rec["state"] == "Revoked":
        return {"ok": False, "code": "RevokedHandle"}
    if rec["holder"] != actor:
        return {"ok": False, "code": "WrongHolder"}
    return {"ok": True, "record": rec}


def close_handle_model(state: dict, actor: int, handle_id: int, generation: int) -> dict:
    res = lookup_handle(state, actor, handle_id, generation)
    if not res["ok"]:
        return res
    if res["record"]["state"] != "Live":
        return {"ok": False, "code": "RevokedHandle"}
    res["record"]["state"] = "Revoked"
    state["handle_count"] -= 1
    return {"ok": True}


def stage_records(raw: bytes, index: dict, owner: int, config: dict,
                  fault: dict | None = None) -> dict:
    if not isinstance(index, dict) or "entries" not in index:
        raise StageReject("Adapter", "InvalidRecord")
    if index.get("count") != len(index["entries"]) or not records_match_archive(raw, index):
        raise StageReject("Adapter", "InvalidRecord")
    if owner == 0:
        raise StageReject("Vfs", "InvalidPrincipal")
    if not valid_vfs_config(config):
        raise StageReject("Vfs", "InvalidConfig")
    count = len(index["entries"])
    required = 1 + count
    if required > config["max_nodes"]:
        raise StageReject("Vfs", "NodeLimit")
    if required > config["max_handles"]:
        raise StageReject("Vfs", "HandleLimit")

    # Isolated staging state. The caller's destination is never passed in or
    # touched; only a complete, audited state is returned.
    nodes = {1: {"id": 1, "generation": 1, "kind": "Directory", "parent": 0,
                 "name": b"", "path": b"", "target": b""}}
    handles = {1: {"id": 1, "generation": 1, "state": "Live", "holder": owner,
                   "node": 1}}
    state = {
        "config": dict(config),
        "nodes": nodes,
        "handles": handles,
        "node_count": 1,
        "handle_count": 1,
        "mount_count": 1,
        "global_root": 1,
    }
    entry_handles = []
    for entry_index, entry in enumerate(index["entries"]):
        path = entry["path"]
        if b"/" in path:
            parent_path = path.rsplit(b"/", 1)[0]
            parent_node = None
            for prior, prior_handle in zip(index["entries"], entry_handles):
                if prior["path"] == parent_path:
                    if prior["kind"] != "Directory":
                        raise StageReject("Adapter", "InvalidRecord")
                    parent_node = prior_handle["node"]
                    break
            if parent_node is None:
                raise StageReject("Adapter", "InvalidRecord")
        else:
            parent_node = 1
        name = path.rsplit(b"/", 1)[-1]
        if len(name) == 0 or len(name) > MAX_NAME_BYTES:
            raise StageReject("Adapter", "InvalidRecord")
        if any(n["parent"] == parent_node and n["name"] == name
               for n in nodes.values()):
            raise StageReject("Vfs", "AlreadyExists")
        if fault is not None and fault.get("at_entry") == entry_index:
            # Synthetic VFS failure part-way through construction; the local
            # state is abandoned without returning any StagedVfs.
            raise StageReject("Vfs", fault.get("code", "NodeLimit"))
        node_id = len(nodes) + 1
        handle_id = max(handles) + 1
        # Read the staged target from the supplied slice at staging time, just
        # as the Blood adapter does, so alias mutations are modeled faithfully.
        target = (
            raw[entry["data_offset"]:entry["data_offset"] + entry["data_len"]]
            if entry["kind"] == "Symlink"
            else b""
        )
        nodes[node_id] = {"id": node_id, "generation": 1, "kind": entry["kind"],
                          "parent": parent_node, "name": name, "path": path,
                          "target": target}
        handles[handle_id] = {"id": handle_id, "generation": 1, "state": "Live",
                              "holder": owner, "node": node_id}
        state["node_count"] += 1
        state["handle_count"] += 1
        entry_handles.append(handles[handle_id])

    # Release all transient entry handles; only the declared root stays live.
    for handle in entry_handles:
        handle["state"] = "Revoked"
        state["handle_count"] -= 1
    violations = _audit(state)
    if violations:
        raise StageReject("Adapter", "AuditFailed")
    if state["node_count"] != required or state["handle_count"] != 1:
        raise StageReject("Adapter", "AuditFailed")
    state["entries"] = count
    state["owner"] = owner
    return state


def stage_archive(raw: bytes, archive_policy: dict | None, owner: int, config: dict,
                  fault: dict | None = None) -> dict:
    try:
        index = parse_newc(raw, archive_policy)
    except ArchiveReject as exc:
        raise StageReject("Archive", exc.code) from exc
    return stage_records(raw, index, owner, config, fault=fault)


def run_case(raw: bytes, *, policy: dict | None = None, owner: int = 1,
             config: dict | None = None, fault: dict | None = None) -> dict:
    cfg = {"max_nodes": 8, "max_handles": 8, "max_mounts": 2}
    if config:
        cfg.update(config)
    try:
        state = stage_archive(raw, policy, owner, cfg, fault=fault)
        paths = {}
        for node in state["nodes"].values():
            if node["parent"] == 0:
                continue
            path = node["path"]
            paths[path.decode("ascii")] = {
                "kind": node["kind"],
                "target": node["target"].decode("ascii", "replace"),
            }
        return {
            "ok": True,
            "entries": state["entries"],
            "nodes": state["node_count"],
            "handles": state["handle_count"],
            "mounts": state["mount_count"],
            "paths": paths,
            "owner": state["owner"],
            "global_root": state["global_root"],
        }
    except StageReject as exc:
        return {"ok": False, "cause": exc.cause, "code": exc.code}


def destination_snapshot(state: dict) -> dict:
    return copy.deepcopy(state)


def default_config() -> dict:
    return {"max_nodes": 8, "max_handles": 8, "max_mounts": 2}


if __name__ == "__main__":
    raise SystemExit("reference.py is a lightweight model module; run tests/test_init_vfs.py")
