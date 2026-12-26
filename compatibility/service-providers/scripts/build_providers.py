#!/usr/bin/env python3
"""Build the service-provider evidence inventory under compatibility/service-providers/.

Reads the preserved compatibility baseline (read-only), inventory records, and
hash-verified additional provider .debs in this lane. Statically inspects payloads,
resolves baseline unresolved service Exec paths and the /etc/modules config link,
and records provider payload evidence, relation/source-chain evidence, license
attribution, and conditional/admin/site-local residuals. No package code executes.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import posixpath
import re
import sys
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
COMPAT = ROOT.parent
REPO = COMPAT.parent
DEFAULT_INVENTORY = REPO / "inventory"
BASELINE = COMPAT
DEFAULT_OUT = ROOT / "dist"
SELECTION_PATH = ROOT / "selection.json"
TARGETS_PATH = ROOT / "targets.json"
LOCK_PATH = ROOT / "debs.lock.json"
SCHEMA = 1
AR_MAGIC = b"!<arch>\n"


# ---------------------------------------------------------------------------
# Static archive and metadata readers (no package code execution)
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_record_sha256(record: dict) -> str:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256_bytes(payload)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: dict) -> dict:
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"path": path.name, "sha256": sha256_bytes(data), "bytes": len(data)}


def gzip_bytes(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def write_jsonl_gz(path: Path, records: list[dict]) -> dict:
    payload = b"".join(
        (json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        for r in records
    )
    data = gzip_bytes(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {
        "path": path.name,
        "sha256": sha256_bytes(data),
        "bytes": len(data),
        "records": len(records),
    }


class DebFormatError(ValueError):
    pass


def parse_ar(data: bytes) -> dict[str, bytes]:
    if not data.startswith(AR_MAGIC):
        raise DebFormatError("not an ar archive")
    pos = len(AR_MAGIC)
    members: dict[str, bytes] = {}
    while pos < len(data):
        if pos + 60 > len(data):
            raise DebFormatError("truncated ar header")
        header = data[pos:pos + 60]
        if header[58:60] != b"`\n":
            raise DebFormatError("bad ar member magic")
        name = header[0:16].decode("ascii", "strict").rstrip(" ")
        if name.endswith("/"):
            name = name[:-1]
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise DebFormatError("bad ar size") from exc
        start = pos + 60
        end = start + size
        if end > len(data):
            raise DebFormatError("truncated ar body")
        if name == "#1" or name.startswith("#1/"):
            raise DebFormatError("unsupported ar long-name extension")
        if name in members:
            raise DebFormatError(f"duplicate ar member {name}")
        members[name] = data[start:end]
        pos = end + (size & 1)
    return members


def open_tar_member(name: str, data: bytes):
    if ".tar" not in name:
        raise DebFormatError(f"{name} is not a tar member")
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise DebFormatError(f"cannot open {name}: {exc}") from exc


def normalize_path(name: str) -> str:
    n = name
    while n.startswith("./"):
        n = n[2:]
    n = n.lstrip("/")
    if not n or n == ".":
        return ""
    parts = n.split("/")
    if any(p == ".." for p in parts):
        raise DebFormatError(f"unsafe tar path {name!r}")
    return "/" + "/".join(p for p in parts if p not in ("", "."))


def parse_control_text(raw: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in raw.decode("utf-8", "strict").splitlines():
        if not line:
            continue
        if line[:1] in (" ", "\t"):
            if key is None:
                raise DebFormatError("control continuation without field")
            fields[key] += "\n" + line[1:]
        else:
            k, sep, v = line.partition(":")
            if not sep:
                raise DebFormatError(f"malformed control line {line!r}")
            key = k.strip()
            fields[key] = v.strip()
    return fields


def parse_license_text(raw: bytes) -> dict:
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    dep5 = any(line.strip().startswith("Format:") for line in lines[:8])
    expressions: set[str] = set()
    copyright_lines: set[str] = set()
    if dep5:
        paragraphs: list[list[str]] = []
        cur: list[str] = []
        for line in lines:
            if line.strip() == "":
                if cur:
                    paragraphs.append(cur)
                    cur = []
            else:
                cur.append(line)
        if cur:
            paragraphs.append(cur)
        for para in paragraphs:
            fields: dict[str, str] = {}
            key = None
            for line in para:
                if line[:1] in (" ", "\t") and key:
                    fields[key] += "\n" + line[1:]
                elif ":" in line:
                    k, v = line.split(":", 1)
                    key = k.strip()
                    fields[key] = v.strip()
            if "License" in fields:
                first = fields["License"].splitlines()[0].strip() if fields["License"] else ""
                if first and first not in ("TIME", "NONE"):
                    expressions.add(first)
            if "Copyright" in fields:
                val = " ".join(p.strip() for p in fields["Copyright"].splitlines() if p.strip())
                if val:
                    copyright_lines.add(val)
    else:
        for line in lines:
            m = re.match(r"\s*License\s*:\s*(.+)$", line, re.I)
            if m and m.group(1).strip():
                expressions.add(m.group(1).strip())
        prose_after = re.compile(
            r"^Copyright\s+(?:holders?|notices?|law|statement|permission|license|text|information|and|or|is|of|to)\b",
            re.I,
        )
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"^\s*Copyright\s*:\s*(.*)$", line, re.I)
            if m:
                val = m.group(1).strip()
                if val:
                    copyright_lines.add(val)
                i += 1
                while i < len(lines):
                    nxt = lines[i]
                    if not nxt.strip() or nxt[:1] not in (" ", "\t"):
                        break
                    piece = nxt.strip()
                    if piece and not re.match(r"^(?:License|Files|Source|Comment|Upstream|Packaging|Maintainer)\s*:", piece, re.I):
                        copyright_lines.add(piece)
                    i += 1
                continue
            stripped = line.strip()
            if stripped and not prose_after.match(stripped):
                if re.search(r"Copyright\s*(?:\([cC]\)|©)", stripped) or re.match(
                    r"^(?:[*#-]+\s*)?(?:[A-Za-z0-9 .,&+_/-]+\s+is\s+)?Copyright\s+(?:\d{4}|[A-Z])",
                    stripped,
                ) or re.match(
                    r"^(?:[*#-]+\s*)?(?:[A-Za-z0-9 .,&+_/-]+\s+is\s+)?[Cc]opyrighted\s+by\b",
                    stripped,
                ):
                    copyright_lines.add(stripped)
            i += 1
    hints = []
    lower = text.lower()
    for name, pat in (
        ("GPL", r"\bgnu general public license\b|\bgpl-[0-9]"),
        ("LGPL", r"\bgnu lesser general public license\b|\blgpl-[0-9]"),
        ("AGPL", r"\bgnu affero general public license\b|\bagpl-[0-9]"),
        ("Apache", r"\bapache license\b|\bapache-[0-9]"),
        ("MIT", r"\bmit license\b|\bpermission is hereby granted, free of charge\b"),
        ("BSD", r"\bbsd license\b|\bredistribution and use in source and binary forms\b"),
        ("MPL", r"\bmozilla public license\b|\bmpl-[0-9]"),
        ("ISC", r"\bisc license\b"),
        ("Public-domain", r"\bpublic domain\b"),
    ):
        if re.search(pat, lower):
            hints.append(name)
    return {
        "format": "dep5" if dep5 else "freeform",
        "license_expressions": sorted(expressions),
        "copyright_lines": sorted(copyright_lines),
        "license_hints": sorted(hints),
    }


def analyze_provider_deb(entry: dict, deb_path: Path) -> dict:
    raw = deb_path.read_bytes()
    members = parse_ar(raw)
    control_names = [n for n in members if n.startswith("control.tar")]
    data_names = [n for n in members if n.startswith("data.tar")]
    if len(control_names) != 1 or len(data_names) != 1:
        raise DebFormatError(f"{deb_path.name}: expected one control.tar and one data.tar member")
    if "debian-binary" not in members or not members["debian-binary"].startswith(b"2."):
        raise DebFormatError(f"{deb_path.name}: missing/invalid debian-binary")
    iid = entry["inventory_id"]
    pkg = entry["package"]
    version = entry["version"]
    arch = entry["architecture"]

    control_fields: dict[str, str] = {}
    conffiles: list[str] = []
    control_members: list[str] = []
    control_sha = None
    control_bytes = 0
    with open_tar_member(control_names[0], members[control_names[0]]) as ctf:
        control_members = sorted(m.name for m in ctf.getmembers())
        for m in ctf:
            n = normalize_path(m.name)
            if not m.isreg():
                continue
            if n == "/control":
                cbytes = ctf.extractfile(m).read()
                control_fields = parse_control_text(cbytes)
                control_sha = sha256_bytes(cbytes)
                control_bytes = len(cbytes)
            elif n == "/conffiles":
                conffiles = sorted({
                    line.strip() for line in ctf.extractfile(m).read().decode("utf-8").splitlines()
                    if line.strip()
                })
    if not control_fields:
        raise DebFormatError(f"{deb_path.name}: missing control")
    for key, want in (("Package", pkg), ("Version", version), ("Architecture", arch)):
        if control_fields.get(key) != want:
            raise DebFormatError(f"{deb_path.name}: control {key} mismatch")

    payload_files: list[dict] = []
    license_records: list[dict] = []
    conffile_set = set(conffiles)
    dir_count = 0
    type_counts: collections.Counter = collections.Counter()
    with open_tar_member(data_names[0], members[data_names[0]]) as dtf:
        for info in dtf:
            path = normalize_path(info.name)
            if not path:
                continue
            if info.isdir():
                dir_count += 1
                continue
            if info.isreg():
                fobj = dtf.extractfile(info)
                data = fobj.read() if fobj is not None else b""
                rec = {
                    "inventory_id": iid,
                    "package": pkg,
                    "path": path,
                    "type": "regular",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "size": len(data),
                    "sha256": sha256_bytes(data),
                    "link_target": None,
                    "is_conffile": path in conffile_set,
                }
                if re.fullmatch(r"/usr/share/doc/[^/]+/copyright", path):
                    parsed = parse_license_text(data)
                    stored_name = f"{pkg}__{version.replace(':', '_')}__{arch}__{path.split('/')[3]}.copyright"
                    license_records.append({
                        "inventory_id": iid,
                        "package": pkg,
                        "path": path,
                        "sha256": sha256_bytes(data),
                        "bytes": len(data),
                        "stored_path": f"licenses/{stored_name}",
                        "format": parsed["format"],
                        "license_expressions": parsed["license_expressions"],
                        "copyright_lines": parsed["copyright_lines"],
                        "license_hints": parsed["license_hints"],
                        "_bytes": data,
                    })
            elif info.issym():
                rec = {
                    "inventory_id": iid,
                    "package": pkg,
                    "path": path,
                    "type": "symlink",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "size": 0,
                    "sha256": None,
                    "link_target": info.linkname,
                    "is_conffile": path in conffile_set,
                }
            elif info.islnk():
                rec = {
                    "inventory_id": iid,
                    "package": pkg,
                    "path": path,
                    "type": "hardlink",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "size": 0,
                    "sha256": None,
                    "link_target": normalize_path(info.linkname),
                    "is_conffile": path in conffile_set,
                }
            else:
                rec = {
                    "inventory_id": iid,
                    "package": pkg,
                    "path": path,
                    "type": "special",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "size": 0,
                    "sha256": None,
                    "link_target": None,
                    "is_conffile": path in conffile_set,
                }
            payload_files.append(rec)
            type_counts[rec["type"]] += 1
    payload_files.sort(key=lambda r: r["path"])
    license_records.sort(key=lambda r: r["path"])

    package_rec = {
        "inventory_id": iid,
        "package": pkg,
        "version": version,
        "architecture": arch,
        "roles": entry["roles"],
        "inventory_record_sha256": entry["inventory_record_sha256"],
        "inventory_filename": entry["inventory_filename"],
        "inventory_sha256": entry["inventory_sha256"],
        "inventory_size_bytes": entry["inventory_size_bytes"],
        "source": entry["source"],
        "origins": entry["origins"],
        "selected_origin": entry["selected_origin"],
        "url": entry["url"],
        "deb_path": entry["deb_path"],
        "deb_sha256": entry["inventory_sha256"],
        "deb_bytes": entry["inventory_size_bytes"],
        "control_sha256": control_sha,
        "control_bytes": control_bytes,
        "control_fields": dict(sorted(control_fields.items())),
        "control_members": control_members,
        "maintainer_scripts_not_executed": True,
        "conffiles": conffiles,
        "counts": {
            "files": len(payload_files),
            "directories": dir_count,
            "file_types": {k: type_counts[k] for k in sorted(type_counts)},
            "license_files": len(license_records),
            "resolved_license_files": 0,
        },
        "payload_paths": sorted(f["path"] for f in payload_files),
        "license_files": [],
    }
    return {
        "package": package_rec,
        "files": payload_files,
        "licenses": license_records,
    }


# ---------------------------------------------------------------------------
# Inputs and baseline
# ---------------------------------------------------------------------------

def verify_inventory(inventory_dir: Path) -> dict:
    sources_lock_path = inventory_dir / "sources.lock.json"
    build_lock_path = inventory_dir / "dist" / "build.lock.json"
    index_path = inventory_dir / "dist" / "inventory.jsonl.gz"
    for p in (sources_lock_path, build_lock_path, index_path):
        if not p.is_file():
            raise RuntimeError(f"missing inventory input {p}")
    sources_lock = read_json(sources_lock_path)
    build_lock = read_json(build_lock_path)
    sources_sha = sha256_file(sources_lock_path)
    if build_lock.get("input_lock_sha256") != sources_sha:
        raise RuntimeError("inventory build.lock input_lock_sha256 does not match sources.lock.json")
    expected = build_lock.get("outputs", {}).get("inventory")
    if not expected:
        raise RuntimeError("inventory build.lock missing inventory output")
    actual_sha = sha256_file(index_path)
    actual_bytes = index_path.stat().st_size
    if actual_sha != expected["sha256"] or actual_bytes != expected["bytes"]:
        raise RuntimeError("inventory.jsonl.gz does not match inventory build.lock")
    target = build_lock["target"]
    if sources_lock.get("target") != target:
        raise RuntimeError("inventory target mismatch")
    return {
        "sources_lock": sources_lock,
        "sources_lock_sha256": sources_sha,
        "build_lock": build_lock,
        "build_lock_sha256": sha256_file(build_lock_path),
        "index_sha256": actual_sha,
        "index_bytes": actual_bytes,
        "target": target,
    }


def load_provider_lock(inventory_dir: Path) -> tuple[dict, dict, dict]:
    info = verify_inventory(inventory_dir)
    selection = read_json(SELECTION_PATH)
    targets_doc = read_json(TARGETS_PATH)
    if selection.get("schema") != 1 or selection.get("type") != "compatibility_service_provider_selection":
        raise RuntimeError("unexpected provider selection schema")
    if targets_doc.get("schema") != 1 or targets_doc.get("type") != "compatibility_service_provider_targets":
        raise RuntimeError("unexpected targets schema")
    if not LOCK_PATH.is_file():
        raise RuntimeError(f"missing {LOCK_PATH}; run fetch_providers.py --download")
    lock = read_json(LOCK_PATH)
    if lock.get("schema") != 1 or lock.get("type") != "compatibility_service_provider_deb_lock":
        raise RuntimeError("unexpected provider debs.lock schema")
    if lock.get("target") != info["target"]:
        raise RuntimeError("provider lock target mismatch")
    expected_inputs = {
        "inventory_sources_lock": {"path": "inventory/sources.lock.json", "sha256": info["sources_lock_sha256"]},
        "inventory_index": {
            "path": "inventory/dist/inventory.jsonl.gz",
            "sha256": info["index_sha256"],
            "bytes": info["index_bytes"],
        },
        "selection": {"path": "selection.json", "sha256": sha256_file(SELECTION_PATH)},
    }
    if lock.get("inputs") != expected_inputs:
        raise RuntimeError("provider debs.lock inputs differ from current inventory/selection")
    selected_ids = {e["inventory_id"] for e in selection["packages"]}
    lock_entries = {e["inventory_id"]: e for e in lock.get("packages", [])}
    if set(lock_entries) != selected_ids:
        raise RuntimeError("provider selection/lock id mismatch")
    # Read selected + referencing baseline records from inventory index; also collect relation-term names.
    baseline_selection = read_json(BASELINE / "selection.json")
    baseline_ids = {e["inventory_id"] for e in baseline_selection["packages"]}
    wanted_records = set(selected_ids) | baseline_ids
    records: dict[str, dict] = {}
    with gzip.open(inventory_dir / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            rec = json.loads(line)
            if rec.get("id") in wanted_records:
                records[rec["id"]] = rec
                if len(records) == len(wanted_records):
                    break
    if len(records) != len(wanted_records):
        raise RuntimeError("missing selected/provider/baseline inventory records")
    entries = []
    for iid in sorted(lock_entries):
        entry = lock_entries[iid]
        rec = records[iid]
        if entry.get("inventory_record_sha256") != canonical_record_sha256(rec):
            raise RuntimeError(f"inventory record hash mismatch for {iid}")
        if entry.get("package") != rec["package"] or entry.get("version") != rec["version"] or \
                entry.get("architecture") != rec["architecture"]:
            raise RuntimeError(f"inventory identity mismatch for {iid}")
        if entry.get("source") != rec.get("source"):
            raise RuntimeError(f"inventory source mismatch for {iid}")
        if entry.get("inventory_filename") != rec.get("filename") or \
                entry.get("inventory_sha256") != rec.get("sha256") or \
                entry.get("inventory_size_bytes") != rec.get("size_bytes"):
            raise RuntimeError(f"inventory file identity mismatch for {iid}")
        if entry.get("origins") != sorted(rec.get("origins", []), key=lambda o: (o["suite"], o["component"])):
            raise RuntimeError(f"inventory origins mismatch for {iid}")
        snapshot_url = info["target"]["snapshot_url"].rstrip("/")
        expected_url = f"{snapshot_url}/{rec['filename'].lstrip('/')}"
        if entry.get("url") != expected_url:
            raise RuntimeError(f"provider URL mismatch for {iid}")
        expected_path = f"primary/debs/{Path(rec['filename']).name}"
        if entry.get("deb_path") != expected_path:
            raise RuntimeError(f"provider deb_path mismatch for {iid}")
        deb_path = ROOT / entry["deb_path"]
        if not deb_path.is_file() or deb_path.stat().st_size != entry["inventory_size_bytes"]:
            raise RuntimeError(f"provider deb missing/size mismatch: {entry['deb_path']}")
        actual_sha = sha256_file(deb_path)
        if actual_sha != entry["inventory_sha256"] or actual_sha != entry["selected_origin"]["sha256"]:
            raise RuntimeError(f"provider deb sha256 mismatch: {entry['deb_path']}")
        entries.append(entry)
    if lock.get("package_count") != len(entries):
        raise RuntimeError("provider package_count mismatch")
    if lock.get("total_bytes") != sum(e["inventory_size_bytes"] for e in entries):
        raise RuntimeError("provider total_bytes mismatch")
    return info, {"selection": selection, "targets": targets_doc, "records": records,
                  "baseline_selection": baseline_selection, "entries": entries,
                  "debs_lock_sha256": sha256_file(LOCK_PATH)}


def verify_baseline() -> dict:
    build_lock_path = BASELINE / "dist" / "build.lock.json"
    if not build_lock_path.is_file():
        raise RuntimeError(f"missing baseline build lock {build_lock_path}")
    lock = read_json(build_lock_path)
    for key in ("files", "summary", "services", "debs_lock"):
        if key == "debs_lock":
            p = BASELINE / "debs.lock.json"
        else:
            expected = lock["outputs"].get({"files": "files.jsonl.gz", "summary": "summary.json",
                                            "services": "services.jsonl.gz"}[key])
            if not expected:
                raise RuntimeError(f"baseline build lock missing {key}")
            p = BASELINE / "dist" / expected["path"]
            if not p.is_file() or sha256_file(p) != expected["sha256"] or p.stat().st_size != expected["bytes"]:
                raise RuntimeError(f"baseline output {key} changed from baseline build.lock")
        if not p.is_file():
            raise RuntimeError(f"missing baseline input/output {p}")
    baseline_selection = read_json(BASELINE / "selection.json")
    files = []
    with gzip.open(BASELINE / "dist" / "files.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            files.append(json.loads(line))
    services = []
    with gzip.open(BASELINE / "dist" / "services.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            services.append(json.loads(line))
    summary = read_json(BASELINE / "dist" / "summary.json")
    return {
        "build_lock": lock,
        "build_lock_sha256": sha256_file(build_lock_path),
        "debs_lock_sha256": sha256_file(BASELINE / "debs.lock.json"),
        "files_sha256": sha256_file(BASELINE / "dist" / "files.jsonl.gz"),
        "services_sha256": sha256_file(BASELINE / "dist" / "services.jsonl.gz"),
        "summary_sha256": sha256_file(BASELINE / "dist" / "summary.json"),
        "selection_sha256": sha256_file(BASELINE / "selection.json"),
        "selection": baseline_selection,
        "files": files,
        "services": services,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Resolution and evidence synthesis
# ---------------------------------------------------------------------------

def path_index_entries(files: list[dict], source: str) -> dict[str, list[dict]]:
    index: dict[str, list[dict]] = {}
    for f in files:
        e = {
            "source": source,
            "inventory_id": f["inventory_id"],
            "package": f["package"],
            "path": f["path"],
            "type": f["type"],
            "mode": f.get("mode"),
            "size": f.get("size", 0),
            "sha256": f.get("sha256"),
            "link_target": f.get("link_target"),
        }
        index.setdefault(f["path"], []).append(e)
    return index


def merge_path_indexes(*indexes: dict[str, list[dict]]) -> dict[str, list[dict]]:
    merged: dict[str, list[dict]] = {}
    for idx in indexes:
        for path, entries in idx.items():
            merged.setdefault(path, []).extend(entries)
    return merged


def resolve_path(path: str, index: dict[str, list[dict]]) -> dict:
    current = posixpath.normpath(path)
    steps = []
    seen = set()
    while current not in seen:
        seen.add(current)
        entries = index.get(current)
        if entries:
            # Prefer a regular/hardlink target if one exists at this exact path.
            regular = next((e for e in entries if e["type"] in ("regular", "hardlink")), None)
            if regular:
                return {"found": True, "resolved_path": current, "steps": steps, "entry": regular}
            sym = next((e for e in entries if e["type"] == "symlink"), None)
            if sym:
                steps.append({
                    "path": current, "action": "symlink", "source": sym["source"],
                    "inventory_id": sym["inventory_id"], "package": sym["package"],
                    "type": sym["type"], "mode": sym["mode"], "link_target": sym["link_target"],
                })
                target = sym.get("link_target") or ""
                if not target:
                    break
                if target.startswith("/"):
                    current = posixpath.normpath(target)
                else:
                    current = posixpath.normpath(posixpath.join(posixpath.dirname(current), target))
                continue
            return {"found": True, "resolved_path": current, "steps": steps, "entry": entries[0]}
        parts = current.split("/")
        moved = False
        for n in range(len(parts) - 1, 0, -1):
            prefix = "/" + "/".join(parts[1:n])
            if not prefix or prefix == "/":
                continue
            prefix_entries = index.get(prefix)
            if not prefix_entries:
                continue
            sym = next((e for e in prefix_entries if e["type"] == "symlink"), None)
            if not sym:
                return {"found": False, "resolved_path": None, "steps": steps, "entry": None}
            steps.append({
                "path": prefix, "action": "symlink_prefix", "source": sym["source"],
                "inventory_id": sym["inventory_id"], "package": sym["package"],
                "type": sym["type"], "mode": sym["mode"], "link_target": sym["link_target"],
            })
            target = sym.get("link_target") or ""
            if target.startswith("/"):
                base = posixpath.normpath(target)
            else:
                base = posixpath.normpath(posixpath.join(posixpath.dirname(prefix), target))
            rest = parts[n:]
            current = posixpath.normpath(posixpath.join(base, *rest)) if rest else base
            moved = True
            break
        if not moved:
            return {"found": False, "resolved_path": None, "steps": steps, "entry": None}
    return {"found": False, "resolved_path": None, "steps": steps, "entry": None}


def provider_payload_index(files: list[dict]) -> dict[str, list[dict]]:
    return path_index_entries(files, "provider")


def relation_evidence(selected_records: dict[str, dict], provider_rec: dict,
                      inventory_records_by_name: dict[str, list[dict]],
                      provider_name: str) -> dict:
    relation_fields = ("Pre-Depends", "Depends", "Recommends", "Suggests", "Enhances")
    direct = []
    source_chain = []
    provided_names = set()
    prov_field = provider_rec.get("fields", {}).get("Provides", "")
    for clause in prov_field.split(","):
        clause = clause.strip()
        if clause:
            provided_names.add(re.split(r"[\s(]", clause, maxsplit=1)[0])
    provider_source_id = provider_rec.get("source", {}).get("id")
    for sel_id in sorted(selected_records):
        rec = selected_records[sel_id]
        for field in relation_fields:
            raw = rec.get("fields", {}).get(field)
            if not raw:
                continue
            for clause in raw.split(","):
                clause = clause.strip()
                if not clause:
                    continue
                for alt in clause.split("|"):
                    alt = alt.strip()
                    name = re.split(r"[\s(:]", alt, maxsplit=1)[0]
                    if not name:
                        continue
                    if name == provider_name or name in provided_names:
                        direct.append({
                            "selected_inventory_id": sel_id,
                            "selected_package": rec["package"],
                            "relation_field": field,
                            "clause": clause,
                            "alternative": alt,
                            "matched_name": name,
                            "match_kind": "package" if name == provider_name else "provides",
                        })
                    else:
                        # Check whether another inventory binary package for this relation
                        # term shares the provider's source id/version (distribution chain).
                        for cand in inventory_records_by_name.get(name, []):
                            if cand.get("source", {}).get("id") == provider_source_id:
                                source_chain.append({
                                    "selected_inventory_id": sel_id,
                                    "selected_package": rec["package"],
                                    "relation_field": field,
                                    "clause": clause,
                                    "alternative": alt,
                                    "relation_term": name,
                                    "relation_term_inventory_id": cand["id"],
                                    "relation_term_package": cand["package"],
                                    "relation_term_source": cand.get("source"),
                                    "source_shared_with_provider": True,
                                })
    return {
        "direct_package_relations": direct,
        "source_chain_relations": source_chain,
    }


def service_reference_details(service: dict) -> dict:
    ref = {
        "service_inventory_id": service["inventory_id"],
        "service_package": service["package"],
        "service_path": service["path"],
        "service_kind": service["kind"],
        "sha256": service.get("sha256"),
        "bytes": service.get("bytes"),
        "link_target": service.get("link_target"),
    }
    if service["kind"] == "systemd-unit":
        sections = service.get("sections", {})
        conditions = {}
        for sec_name, sec in sections.items():
            for key, vals in sec.items():
                if key.startswith("Condition"):
                    conditions[key] = list(vals)
        ref.update({
            "unit_name": service.get("unit_name"),
            "description": service.get("description"),
            "exec_start": service.get("exec_start"),
            "exec_paths": service.get("exec_paths"),
            "conditions": conditions,
            "failure_ignored_exec_prefix": any(
                v.lstrip().startswith("-") for v in service.get("exec_start", [])
            ),
        })
    elif service["kind"] == "dbus-service":
        ref.update({
            "bus": service.get("bus"),
            "name": service.get("name"),
            "exec": service.get("exec"),
            "systemd_service": service.get("systemd_service"),
        })
    elif service["kind"] == "config-fragment-link":
        ref.update({
            "fragment_type": service.get("fragment_type"),
            "link_target": service.get("link_target"),
            "resolved_target": service.get("resolved_target"),
        })
    return ref


def build(out_dir: Path = DEFAULT_OUT, inventory_dir: Path = DEFAULT_INVENTORY) -> dict:
    info, pl = load_provider_lock(inventory_dir)
    baseline = verify_baseline()
    provider_entries = pl["entries"]
    records = pl["records"]
    provider_records = {e["inventory_id"]: records[e["inventory_id"]] for e in provider_entries}
    baseline_ids = {e["inventory_id"] for e in baseline["selection"]["packages"]}
    selected_records = {iid: records[iid] for iid in baseline_ids}

    analysis = {}
    for entry in provider_entries:
        analysis[entry["inventory_id"]] = analyze_provider_deb(entry, ROOT / entry["deb_path"])

    # Resolve cross-provider doc-directory symlinks (e.g. kmod /usr/share/doc/kmod -> libkmod2).
    copyright_index = {}
    for res in analysis.values():
        for lr in res["licenses"]:
            copyright_index[lr["path"]] = lr
    for res in analysis.values():
        pkg = res["package"]
        for f in res["files"]:
            if f["type"] != "symlink" or not f["path"].startswith("/usr/share/doc/"):
                continue
            target = f.get("link_target") or ""
            candidate = None
            if f["path"].count("/") == 4:
                base = posixpath.normpath(posixpath.join(posixpath.dirname(f["path"]), target))
                candidate = base.rstrip("/") + "/copyright"
            elif f["path"].count("/") == 5 and f["path"].endswith("/copyright"):
                candidate = posixpath.normpath(posixpath.join(posixpath.dirname(f["path"]), target))
            if candidate and candidate in copyright_index:
                lr = copyright_index[candidate]
                pkg["license_files"].append({
                    "path": lr["path"],
                    "sha256": lr["sha256"],
                    "bytes": lr["bytes"],
                    "stored_path": lr["stored_path"],
                    "format": lr["format"],
                    "license_expressions": lr["license_expressions"],
                    "license_hints": lr["license_hints"],
                    "source_inventory_id": lr["inventory_id"],
                    "source_package": lr["package"],
                    "via_doc_symlink": f["path"],
                    "doc_link_target": target,
                })
        direct = [{
            "path": lr["path"],
            "sha256": lr["sha256"],
            "bytes": lr["bytes"],
            "stored_path": lr["stored_path"],
            "format": lr["format"],
            "license_expressions": lr["license_expressions"],
            "license_hints": lr["license_hints"],
            "source_inventory_id": lr["inventory_id"],
            "source_package": lr["package"],
        } for lr in res["licenses"]]
        pkg["direct_license_files"] = direct
        existing = {(x["path"], x.get("via_doc_symlink")) for x in pkg["license_files"]}
        for d in direct:
            key = (d["path"], None)
            if key not in existing:
                pkg["license_files"].append(d)
        pkg["license_files"].sort(key=lambda x: (x["path"], x.get("via_doc_symlink") or ""))
        pkg["counts"]["license_files"] = len(direct)
        pkg["counts"]["resolved_license_files"] = len(pkg["license_files"])

    packages = [analysis[e["inventory_id"]]["package"] for e in provider_entries]
    packages.sort(key=lambda r: r["inventory_id"])
    provider_files = sorted(
        (r for p in analysis.values() for r in p["files"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )
    license_records = sorted(
        (r for p in analysis.values() for r in p["licenses"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )

    baseline_index = path_index_entries(baseline["files"], "baseline")
    provider_index = provider_payload_index(provider_files)
    union_index = merge_path_indexes(baseline_index, provider_index)

    # Inventory lookup by package name for relation source-chain evidence.
    relation_terms = set()
    for rec in selected_records.values():
        for field in ("Pre-Depends", "Depends", "Recommends", "Suggests", "Enhances"):
            raw = rec.get("fields", {}).get(field) or ""
            for clause in raw.split(","):
                for alt in clause.split("|"):
                    name = re.split(r"[\s(:]", alt.strip(), maxsplit=1)[0]
                    if name:
                        relation_terms.add(name)
    relation_terms.update({"initscripts"})
    inventory_records_by_name: dict[str, list[dict]] = collections.defaultdict(list)
    with gzip.open(inventory_dir / "dist" / "inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            if "|" not in line:
                continue
            rec = json.loads(line)
            if rec.get("package") in relation_terms:
                inventory_records_by_name[rec["package"]].append(rec)

    source_declarations = {}
    with gzip.open(inventory_dir / "dist" / "source_inventory.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("package") == "sysvinit":
                binaries = [b.strip() for b in rec.get("fields", {}).get("Binary", "").split(",") if b.strip()]
                if "initscripts" in binaries:
                    source_declarations[rec["id"]] = {
                        "source_id": rec["id"],
                        "package": rec["package"],
                        "version": rec["version"],
                        "binary_field": rec.get("fields", {}).get("Binary"),
                        "declares_initscripts": True,
                        "binary_record_in_inventory": bool(inventory_records_by_name.get("initscripts")),
                        "origins": rec.get("origins"),
                    }

    unresolved_refs_by_path: dict[str, list[dict]] = collections.defaultdict(list)
    for ref in baseline["summary"]["counts"]["service_exec_references"]["unresolved_references"]:
        unresolved_refs_by_path[ref["exec_path"]].append(ref)
    services_by_key = {(s["inventory_id"], s["path"], s["kind"]): s for s in baseline["services"]}

    target_records = []
    for t in pl["targets"]["targets"]:
        target_path = t["target_path"]
        kind = t["kind"]
        candidates = []
        for cid in t.get("candidate_provider_ids", []):
            if cid not in provider_records:
                raise RuntimeError(f"target candidate {cid} not in provider selection")
            desc = provider_records[cid]
            cand = {
                "candidate_inventory_id": cid,
                "candidate_package": desc["package"],
                "candidate_version": desc["version"],
                "candidate_source": desc.get("source"),
                "candidate_inventory_record_sha256": canonical_record_sha256(desc),
                "roles": analysis[cid]["package"]["roles"],
            }
            resolution = resolve_path(target_path, union_index)
            matched_provider = False
            matched_payload = None
            steps = resolution["steps"]
            if resolution["found"] and resolution["entry"]:
                # Match only when the terminal resolved entry belongs to this candidate,
                # or the target path itself is a symlink shipped by this candidate.
                terminal_source = resolution["entry"]["source"]
                terminal_iid = resolution["entry"]["inventory_id"]
                target_symlink_by_candidate = any(
                    st["source"] == "provider" and st["inventory_id"] == cid for st in steps
                )
                if terminal_iid == cid:
                    matched_provider = True
                    matched_payload = resolution["entry"]
                elif target_symlink_by_candidate and terminal_iid == cid:
                    matched_provider = True
                    matched_payload = resolution["entry"]
            if not matched_provider:
                # Try direct membership in candidate payload (before considering merged /usr).
                candidate_files = analysis[cid]["files"]
                direct_entry = next((f for f in candidate_files if f["path"] == target_path), None)
                if direct_entry:
                    matched_provider = True
                    matched_payload = {
                        "source": "provider", "inventory_id": cid, "package": desc["package"],
                        "path": direct_entry["path"], "type": direct_entry["type"],
                        "mode": direct_entry["mode"], "size": direct_entry["size"],
                        "sha256": direct_entry["sha256"], "link_target": direct_entry["link_target"],
                    }
            direct_entry = next(
                (f for f in analysis[cid]["files"] if f["path"] == target_path), None
            )
            cand["direct_target_payload_entry"] = (
                {
                    "path": direct_entry["path"],
                    "type": direct_entry["type"],
                    "mode": direct_entry["mode"],
                    "size": direct_entry["size"],
                    "sha256": direct_entry["sha256"],
                    "link_target": direct_entry["link_target"],
                } if direct_entry else None
            )
            cand["matched"] = matched_provider
            cand["resolution_steps"] = steps
            cand["matched_payload"] = matched_payload
            if matched_provider and matched_payload:
                # Resolve the matched payload path further if it is a symlink (e.g. gjs -> gjs-console).
                matched_resolved = resolve_path(matched_payload["path"], union_index)
                cand["resolved_payload_path"] = matched_resolved["resolved_path"] if matched_resolved["found"] else None
                cand["resolved_payload_type"] = (
                    matched_resolved["entry"]["type"] if matched_resolved["found"] and matched_resolved["entry"] else None
                )
                cand["resolved_payload_sha256"] = (
                    matched_resolved["entry"]["sha256"] if matched_resolved["found"] and matched_resolved["entry"] else None
                )
            else:
                cand["resolved_payload_path"] = None
                cand["resolved_payload_type"] = None
                cand["resolved_payload_sha256"] = None
            cand["relation_evidence"] = relation_evidence(
                selected_records, desc, inventory_records_by_name, desc["package"]
            )
            candidates.append(cand)

        def matches_provider(cand: dict) -> bool:
            return bool(cand["matched"])

        matched_candidates = [c for c in candidates if matches_provider(c)]
        referencing_services = []
        if kind == "exec":
            for ref in unresolved_refs_by_path.get(target_path, []):
                key = (ref["service_inventory_id"], ref["service_path"], ref["service_kind"])
                service = services_by_key.get(key)
                if service is None:
                    raise RuntimeError(f"missing baseline service {key}")
                ref_detail = service_reference_details(service)
                ref_detail["exec_path"] = ref["exec_path"]
                ref_detail["baseline_reference"] = ref
                referencing_services.append(ref_detail)
        elif kind == "config_link":
            link_path = t.get("source_service_path")
            link_target = t.get("source_link_target")
            for svc in baseline["services"]:
                if svc.get("kind") == "config-fragment-link" and svc.get("resolved_target") == target_path:
                    if link_path and svc.get("path") != link_path:
                        continue
                    if link_target and svc.get("link_target") != link_target:
                        continue
                    referencing_services.append(service_reference_details(svc))
        referencing_services.sort(key=lambda r: (
            r["service_inventory_id"], r["service_path"], r["service_kind"],
            r.get("exec_path") or "",
        ))

        if matched_candidates:
            status = "resolved_provider_payload"
            selected_provider_ids = [c["candidate_inventory_id"] for c in matched_candidates]
            evidence_notes = [
                "Payload path resolved from hash-verified provider .deb(s) and baseline path context.",
            ]
            if kind == "config_link":
                evidence_notes.append("Provider payload contains the link target path.")
        else:
            status = t.get("if_no_provider_classification", "unresolved_not_proven_absent")
            selected_provider_ids = []
            evidence_notes = [t.get("no_provider_rationale", "No candidate provider matched the target path.")]

        conditions = []
        for ref in referencing_services:
            if ref.get("conditions"):
                conditions.append({
                    "service_inventory_id": ref["service_inventory_id"],
                    "service_path": ref["service_path"],
                    "conditions": ref["conditions"],
                    "failure_ignored_exec_prefix": ref.get("failure_ignored_exec_prefix", False),
                })
        conditional_activation = bool(conditions)
        if status == "resolved_provider_payload" and conditional_activation:
            activation_context = "conditional_provider_payload"
        elif status == "resolved_provider_payload":
            activation_context = "unconditional_provider_payload"
        elif status == "conditional_admin_created":
            activation_context = "conditional_admin_created"
        else:
            activation_context = "conditional_site_local_unresolved"

        absence_evidence = {
            "contents_index_available": False,
            "path_proven_absent_from_archive": False,
            "proven_absent_scope": None,
            "note": "The snapshot has no Contents index, so path-level absence across all archive packages is not proven; only selected/candidate payload membership or absence is proven.",
        }
        if target_path == "/etc/rc.local":
            absence_evidence.update({
                "selected_payload_has_path": bool(path_index_entries(baseline["files"], "baseline").get(target_path)),
                "candidate_payloads_checked": [],
                "inventory_binary_package_records_for_initscripts": [
                    rec["id"] for rec in inventory_records_by_name.get("initscripts", [])
                ],
                "source_declarations": source_declarations,
                "proven_absent_scope": "no binary package named initscripts in snapshot binary index; file ownership across all archive packages unproven without Contents",
            })
        elif target_path == "/etc/modules":
            absence_evidence.update({
                "selected_payload_has_path": bool(path_index_entries(baseline["files"], "baseline").get(target_path)),
                "candidate_payloads_checked": [
                    {
                        "inventory_id": c["candidate_inventory_id"],
                        "package": c["candidate_package"],
                        "has_target_path": c["matched"],
                    } for c in candidates
                ],
                "proven_absent_scope": "candidate kmod payload lacks /etc/modules; global archive absence unproven without Contents",
            })

        target_records.append({
            "target_path": target_path,
            "kind": kind,
            "status": status,
            "activation_context": activation_context,
            "notes": t.get("notes"),
            "referencing_services": referencing_services,
            "conditions": conditions,
            "conditional_activation": conditional_activation,
            "provider_inventory_ids": selected_provider_ids,
            "candidate_providers": candidates,
            "evidence_notes": evidence_notes,
            "absence_evidence": absence_evidence,
            "proven_absent_from_archive": absence_evidence["path_proven_absent_from_archive"],
            "residual": (
                None if status == "resolved_provider_payload" else
                "Conditional/admin-created or site-local path; no packaged provider payload proven. "
                "Not marked proven absent because no Contents index exists."
            ),
        })
    target_records.sort(key=lambda r: (r["kind"], r["target_path"]))

    # Outputs
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, dict] = {}
    outputs["providers.jsonl.gz"] = write_jsonl_gz(out_dir / "providers.jsonl.gz", packages)
    outputs["payload_index.jsonl.gz"] = write_jsonl_gz(out_dir / "payload_index.jsonl.gz", provider_files)
    outputs["resolutions.json"] = write_json(out_dir / "resolutions.json", {
        "schema": SCHEMA,
        "type": "compatibility_service_provider_resolutions",
        "description": "Resolution of baseline unresolved service Exec paths and config-fragment-link target.",
        "targets": target_records,
    })
    for lr in license_records:
        raw = lr.pop("_bytes")
        stored = out_dir / lr["stored_path"]
        stored.parent.mkdir(parents=True, exist_ok=True)
        stored.write_bytes(raw)
        outputs[lr["stored_path"]] = {
            "path": lr["stored_path"], "sha256": sha256_bytes(raw), "bytes": len(raw)
        }
    outputs["licenses.jsonl.gz"] = write_jsonl_gz(out_dir / "licenses.jsonl.gz", license_records)

    # License common-license references vs baseline base-files.
    baseline_paths = {f["path"] for f in baseline["files"]}
    common_refs = set()
    for lr in license_records:
        stored_path = out_dir / lr["stored_path"]
        text = stored_path.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/usr/share/common-licenses/[A-Za-z0-9._+-]+", text):
            common_refs.add(m.group(0).rstrip(".,;:)]"))
    common_refs_sorted = sorted(common_refs)
    common_refs_unresolved_baseline = sorted(p for p in common_refs_sorted if p not in baseline_paths)

    status_counts = collections.Counter(t["status"] for t in target_records)
    activation_counts = collections.Counter(t["activation_context"] for t in target_records)
    target_kind_counts = collections.Counter(t["kind"] for t in target_records)
    license_formats = collections.Counter(p["format"] for p in license_records)
    packages_with_direct_license = sum(1 for p in packages if p["counts"]["license_files"])
    packages_with_resolved_license = sum(
        1 for p in packages if p["direct_license_files"] or any(
            l.get("via_doc_symlink") for l in p["license_files"]
        )
    )
    summary = {
        "schema": SCHEMA,
        "type": "compatibility_service_provider_summary",
        "target": info["target"],
        "inputs": {
            "inventory_sources_lock_sha256": info["sources_lock_sha256"],
            "inventory_index_sha256": info["index_sha256"],
            "provider_selection_sha256": sha256_file(SELECTION_PATH),
            "provider_targets_sha256": sha256_file(TARGETS_PATH),
            "provider_debs_lock_sha256": pl["debs_lock_sha256"],
            "baseline_build_lock_sha256": baseline["build_lock_sha256"],
            "baseline_debs_lock_sha256": baseline["debs_lock_sha256"],
            "baseline_selection_sha256": baseline["selection_sha256"],
            "baseline_files_sha256": baseline["files_sha256"],
            "baseline_services_sha256": baseline["services_sha256"],
            "baseline_summary_sha256": baseline["summary_sha256"],
            "baseline_inventory_index_sha256": baseline["summary"]["inputs"]["inventory_index_sha256"],
            "baseline_inventory_sources_lock_sha256": baseline["summary"]["inputs"]["inventory_sources_lock_sha256"],
        },
        "counts": {
            "provider_packages": len(packages),
            "provider_deb_bytes": sum(p["deb_bytes"] for p in packages),
            "provider_payload_files": len(provider_files),
            "provider_payload_file_types": dict(sorted(collections.Counter(f["type"] for f in provider_files).items())),
            "targets": len(target_records),
            "target_kinds": {k: target_kind_counts[k] for k in sorted(target_kind_counts)},
            "target_statuses": {k: status_counts[k] for k in sorted(status_counts)},
            "target_activation_contexts": {k: activation_counts[k] for k in sorted(activation_counts)},
            "resolved_provider_payload": status_counts["resolved_provider_payload"],
            "conditional_admin_created": status_counts["conditional_admin_created"],
            "conditional_site_local_unresolved": status_counts["conditional_site_local_unresolved"],
            "unresolved_not_proven_absent": (
                status_counts["conditional_site_local_unresolved"]
                + sum(
                    v for k, v in status_counts.items()
                    if k not in ("resolved_provider_payload", "conditional_admin_created",
                                 "conditional_site_local_unresolved")
                )
            ),
            "proven_absent_unresolved": sum(
                1 for t in target_records
                if t["status"] != "resolved_provider_payload"
                and t["absence_evidence"].get("path_proven_absent_from_archive")
            ),
            "paths_proven_absent_from_archive": sum(
                1 for t in target_records
                if t["absence_evidence"].get("path_proven_absent_from_archive")
            ),
            "licenses": {
                "copyright_files": len(license_records),
                "formats": {k: license_formats[k] for k in sorted(license_formats)},
                "packages_with_direct_copyright": packages_with_direct_license,
                "packages_with_resolved_copyright": packages_with_resolved_license,
                "byte_total": sum(l["bytes"] for l in license_records),
                "common_license_references": common_refs_sorted,
                "common_license_references_unresolved_in_baseline": common_refs_unresolved_baseline,
            },
        },
        "targets": [
            {
                "target_path": t["target_path"],
                "kind": t["kind"],
                "status": t["status"],
                "activation_context": t["activation_context"],
                "provider_inventory_ids": t["provider_inventory_ids"],
                "resolved_paths": [c.get("resolved_payload_path") for c in t["candidate_providers"]
                                     if c.get("matched") and c.get("resolved_payload_path")],
                "referencing_service_count": len(t["referencing_services"]),
            } for t in target_records
        ],
    }
    outputs["summary.json"] = write_json(out_dir / "summary.json", summary)

    gaps = [
        {
            "id": "E-GAP-CONTENTS-01",
            "category": "ownership",
            "severity": "medium",
            "observed": {"contents_index_available": False},
            "root_cause": "The pinned snapshot inventory has no Contents-amd64 index; provider ownership is proven by inspecting the exact hash-verified provider .deb payloads, not by a signed archive file-ownership index.",
            "closure": "Fetch/authenticate signed Contents indexes and add file-ownership proof for the wider archive.",
        },
        {
            "id": "E-GAP-ABSENCE-01",
            "category": "absence-proof",
            "severity": "medium",
            "observed": {
                "conditional_admin_created": status_counts["conditional_admin_created"],
                "conditional_site_local_unresolved": status_counts["conditional_site_local_unresolved"],
                "unresolved_not_proven_absent": summary["counts"]["unresolved_not_proven_absent"],
                "proven_absent_unresolved": summary["counts"]["proven_absent_unresolved"],
                "contents_index_available": False,
            },
            "root_cause": "Paths with no matching provider payload (/etc/rc.local, /etc/modules) are classified as conditional/admin-created or site-local unresolved. Absence from every archive package is not proven without a Contents index; only specific binary/source records and candidate payloads were checked.",
            "closure": "Add Contents-index search plus explicit site/admin-created policy; keep admin-created hooks distinct from package payloads.",
        },
        {
            "id": "E-GAP-PROVIDER-CLOSURE-01",
            "category": "scope",
            "severity": "medium",
            "observed": {
                "provider_packages": len(packages),
                "selected_closure_resolved": False,
            },
            "root_cause": "Provider debs are additional hash-verified payloads pinned to inventory records; their own dependencies are not solved or added, and provider selection is targeted at baseline unresolved paths rather than full install closure.",
            "closure": "Run a solver-verified closure for the combined baseline+providers package set; add any remaining provider dependencies only with the same hash/record ties.",
        },
        {
            "id": "E-GAP-BEHAVIOR-01",
            "category": "behavior",
            "severity": "medium",
            "observed": {"package_code_executed": False, "behavioral_tests_executed": False},
            "root_cause": "Provider resolution is static payload/evidence analysis; no provider binary, maintainer script, systemd unit, or D-Bus service was executed.",
            "closure": "Execute the existing compatibility behavioral criteria on a disposable VM/image including provider packages, with recorded evidence.",
        },
        {
            "id": "E-GAP-LICENSE-01",
            "category": "license",
            "severity": "low",
            "observed": {
                "copyright_files": len(license_records),
                "packages_with_direct_copyright": packages_with_direct_license,
                "packages_with_resolved_copyright": packages_with_resolved_license,
                "common_license_references_unresolved_in_baseline": len(common_refs_unresolved_baseline),
            },
            "root_cause": "Provider copyright texts are stored verbatim and resolved across doc symlinks, but license expressions remain upstream wording/static heuristic hints, not legal SPDX review.",
            "closure": "Perform legal SPDX normalization while keeping verbatim copyright texts as attribution.",
        },
    ]
    coverage = {
        "schema": SCHEMA,
        "type": "compatibility_service_provider_coverage",
        "target": info["target"],
        "coverage_unit": "additional hash-verified Ubuntu .deb payloads resolving baseline service Exec paths/config link",
        "package_code_executed": False,
        "metrics": {
            "provider_packages": len(packages),
            "provider_payload_files": len(provider_files),
            "targets": len(target_records),
            "target_statuses": summary["counts"]["target_statuses"],
            "target_activation_contexts": summary["counts"]["target_activation_contexts"],
            "licenses": summary["counts"]["licenses"],
            "behavioral_tests_executed": False,
        },
        "gaps": gaps,
    }
    outputs["coverage.json"] = write_json(out_dir / "coverage.json", coverage)

    build_lock = {
        "schema": SCHEMA,
        "type": "compatibility_service_provider_build_lock",
        "target": info["target"],
        "inputs": summary["inputs"],
        "package_code_executed": False,
        "host_parser": {
            "python": sys.version.split()[0],
            "stdlib_only": True,
            "subprocess_used": False,
        },
        "outputs": {k: outputs[k] for k in sorted(outputs)},
    }
    write_json(out_dir / "build.lock.json", build_lock)
    return build_lock


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--inventory-dir", type=Path, default=DEFAULT_INVENTORY)
    args = parser.parse_args()
    try:
        lock = build(args.out_dir, args.inventory_dir)
    except Exception as exc:
        print(f"service-providers build failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"built service-provider evidence in {args.out_dir}: "
        f"{len(lock['outputs'])} locked outputs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
