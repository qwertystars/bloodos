#!/usr/bin/env python3
"""Build the reproducible BloodOS compatibility interface inventory.

Reads only:
  - inventory/dist/inventory.jsonl.gz (+ inventory build/source locks) for exact ties
  - compatibility/selection.json and compatibility/debs.lock.json
  - compatibility/primary/debs/*.deb (hash-verified)
  - compatibility/criteria/behavior.json

Writes deterministic gzip JSONL, JSON summaries, license attribution files, and
build.lock.json under the output directory (default compatibility/dist).

Never executes package code: .deb archives are parsed statically in memory with
Python stdlib primitives (ar/tar/ELF readers).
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
sys.path.insert(0, str(SCRIPT_DIR))
import debstatic  # noqa: E402
import fetch_debs  # noqa: E402

DEFAULT_INVENTORY = ROOT.parent / "inventory"
DEFAULT_OUT = ROOT / "dist"
CRITERIA_PATH = ROOT / "criteria" / "behavior.json"
SCHEMA = 1

SYSTEMD_UNIT_SUFFIXES = {
    ".service", ".socket", ".target", ".timer", ".path", ".mount",
    ".automount", ".slice", ".scope", ".device", ".swap",
}
SYSTEMD_ENABLEMENT_SUFFIXES = (".wants", ".requires", ".upholds")
SYSTEMD_UNIT_DIRS = [
    ("system", "/usr/lib/systemd/system/"),
    ("system", "/lib/systemd/system/"),
    ("system", "/etc/systemd/system/"),
    ("user", "/usr/lib/systemd/user/"),
    ("user", "/etc/systemd/user/"),
]
DBUS_SERVICE_DIRS = [
    ("session", "/usr/share/dbus-1/services/"),
    ("session", "/etc/dbus-1/services/"),
    ("system", "/usr/share/dbus-1/system-services/"),
    ("system", "/etc/dbus-1/system-services/"),
]
DBUS_POLICY_DIRS = [
    ("system", "/usr/share/dbus-1/system.d/"),
    ("system", "/etc/dbus-1/system.d/"),
    ("session", "/usr/share/dbus-1/session.d/"),
    ("session", "/etc/dbus-1/session.d/"),
]
DBUS_MAIN_CONFIGS = {
    "/usr/share/dbus-1/system.conf": "system",
    "/etc/dbus-1/system.conf": "system",
    "/usr/share/dbus-1/session.conf": "session",
    "/etc/dbus-1/session.conf": "session",
}
CONFIG_FRAGMENT_DIRS = {
    "/usr/lib/modules-load.d/": "modules-load",
    "/etc/modules-load.d/": "modules-load",
    "/usr/lib/sysctl.d/": "sysctl",
    "/etc/sysctl.d/": "sysctl",
    "/usr/lib/tmpfiles.d/": "tmpfiles",
    "/etc/tmpfiles.d/": "tmpfiles",
    "/usr/lib/sysusers.d/": "sysusers",
    "/etc/sysusers.d/": "sysusers",
    "/usr/lib/binfmt.d/": "binfmt",
    "/etc/binfmt.d/": "binfmt",
}
UDEV_RULE_DIRS = ["/usr/lib/udev/rules.d/", "/lib/udev/rules.d/", "/etc/udev/rules.d/"]
UDEV_HWDB_DIRS = ["/usr/lib/udev/hwdb.d/", "/lib/udev/hwdb.d/", "/etc/udev/hwdb.d/"]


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
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "records": len(records),
    }


def write_json(path: Path, obj: dict) -> dict:
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"path": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def normalize_tar_path(name: str) -> str:
    n = name
    while n.startswith("./"):
        n = n[2:]
    n = n.lstrip("/")
    if not n or n == ".":
        return ""
    parts = n.split("/")
    if any(p == ".." for p in parts):
        raise debstatic.DebFormatError(f"unsafe tar path {name!r}")
    return "/" + "/".join(p for p in parts if p not in ("", "."))


def parse_keyfile(text: str) -> dict[str, dict[str, list[str]]]:
    """Parse simple INI-like systemd/desktop/portal/session key files."""
    joined: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = (buf + raw) if buf else raw
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2 == 1:
            buf = line[:-1] + " "
            continue
        buf = ""
        joined.append(line)
    if buf:
        joined.append(buf.rstrip())
    sections: dict[str, dict[str, list[str]]] = {}
    current = ""
    for line in joined:
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            current = s[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        sections.setdefault(current, {}).setdefault(key, []).append(value.strip())
    return sections


def kv_first(sections: dict, section: str, key: str, default=None):
    vals = sections.get(section, {}).get(key)
    if vals:
        return vals[0]
    return default


def split_semicolon(value: str | None) -> list[str]:
    if not value:
        return []
    return [x.strip() for x in value.split(";") if x.strip()]


def split_space(value: str | None) -> list[str]:
    if not value:
        return []
    return [x.strip() for x in value.split() if x.strip()]


def extract_exec_paths(values: list[str]) -> list[str]:
    out = []
    for value in values:
        token = value.strip().split(None, 1)[0] if value.strip() else ""
        token = token.lstrip("-@:+!")
        if not token or token.startswith("%"):
            continue
        if token.startswith("/"):
            out.append(token)
    return sorted(set(out))


def _extract_freeform_copyright_lines(lines: list[str]) -> list[str]:
    """Extract copyright notices from freeform /usr/share/doc copyright texts.

    This is a static text heuristic (no legal interpretation): it keeps old-style
    ``Copyright:`` field blocks (including indented continuation lines) and lines
    that begin with copyright notices such as ``Copyright (C) ...``, ``Copyright ©``,
    ``Copyright <name>``, ``X is Copyright ...`` or ``... copyrighted by ...``.
    """
    noticed: set[str] = set()
    prose_after = re.compile(
        r"^Copyright\s+(?:holders?|notices?|law|statement|permission|license|text|"
        r"information|and|or|is|of|to)\b",
        re.I,
    )
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^\s*Copyright\s*:\s*(.*)$", line, re.I)
        if m:
            val = m.group(1).strip()
            if val:
                noticed.add(val)
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if not nxt.strip() or nxt[:1] not in (" ", "\t"):
                    break
                piece = nxt.strip()
                if piece and not re.match(r"^(?:License|Files|Source|Comment|Upstream|Packaging|Maintainer)\s*:", piece, re.I):
                    noticed.add(piece)
                i += 1
            continue
        stripped = line.strip()
        if stripped:
            # Notices that carry an explicit copyright symbol/marker anywhere on the line.
            if not prose_after.match(stripped) and re.search(r"Copyright\s*(?:\([cC]\)|©)", stripped):
                noticed.add(stripped)
            else:
                # Notice-like lines starting with Copyright / X is Copyright / copyrighted by.
                if not prose_after.match(stripped) and (
                    re.match(r"^(?:[*#-]+\s*)?(?:[A-Za-z0-9 .,&+_/-]+\s+is\s+)?Copyright\s+(?:\d{4}|[A-Z])", stripped)
                    or re.match(r"^(?:[*#-]+\s*)?(?:[A-Za-z0-9 .,&+_/-]+\s+is\s+)?[Cc]opyrighted\s+by\b", stripped)
                ):
                    noticed.add(stripped)
        i += 1
    return sorted(noticed)


def parse_license_text(raw: bytes) -> dict:
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    is_dep5 = any(line.strip().startswith("Format:") for line in lines[:8])
    license_expressions: list[str] = []
    copyright_lines: list[str] = []
    license_hints: list[str] = []
    if is_dep5:
        paragraphs: list[list[str]] = []
        current: list[str] = []
        for line in lines:
            if line.strip() == "":
                if current:
                    paragraphs.append(current)
                    current = []
            else:
                current.append(line)
        if current:
            paragraphs.append(current)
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
                    license_expressions.append(first)
            if "Copyright" in fields:
                val = " ".join(part.strip() for part in fields["Copyright"].splitlines() if part.strip())
                if val:
                    copyright_lines.append(val)
        fmt = "dep5"
    else:
        fmt = "freeform"
        for line in lines:
            m = re.match(r"\s*License\s*:\s*(.+)$", line, re.I)
            if m:
                val = m.group(1).strip()
                if val:
                    license_expressions.append(val)
        copyright_lines = _extract_freeform_copyright_lines(lines)
        text_lower = text.lower()
        patterns = [
            ("GPL", r"\bgnu general public license\b|\bgpl-[0-9]"),
            ("LGPL", r"\bgnu lesser general public license\b|\blgpl-[0-9]"),
            ("AGPL", r"\bgnu affero general public license\b|\bagpl-[0-9]"),
            ("Apache", r"\bapache license\b|\bapache-[0-9]"),
            ("MIT", r"\bmit license\b|\bpermission is hereby granted, free of charge\b"),
            ("BSD", r"\bbsd license\b|\bredistribution and use in source and binary forms\b"),
            ("MPL", r"\bmozilla public license\b|\bmpl-[0-9]"),
            ("ISC", r"\bisc license\b"),
            ("Public-domain", r"\bpublic domain\b"),
        ]
        for name, pat in patterns:
            if re.search(pat, text_lower):
                license_hints.append(name)
    return {
        "format": fmt,
        "license_expressions": sorted(set(license_expressions)),
        "copyright_lines": sorted(set(copyright_lines)),
        "license_hints": sorted(set(license_hints)),
    }


def _ini_sections_record(sections: dict) -> dict:
    return {
        section: {key: list(vals) for key, vals in sorted(keys.items())}
        for section, keys in sorted(sections.items())
    }


def parse_dbus_busconfig(text: str) -> dict:
    """Parse public D-Bus bus configuration/policy XML without executing D-Bus."""
    root = ET.fromstring(text)
    policies = []
    rule_total = 0
    includes = []
    includedirs = []
    listen = []
    auth = []
    limits = []
    bus_type = user = servicehelper = pidfile = None
    for child in root:
        tag = strip_ns(child.tag)
        text_val = (child.text or "").strip()
        if tag == "policy":
            p = {
                "context": child.get("context"),
                "user": child.get("user"),
                "group": child.get("group"),
                "rules": [],
            }
            for rule_elem in child:
                action = strip_ns(rule_elem.tag)
                if action in ("allow", "deny"):
                    p["rules"].append({
                        "action": action,
                        "attributes": dict(sorted(rule_elem.attrib.items())),
                    })
                    rule_total += 1
            policies.append(p)
        elif tag == "include":
            includes.append({
                "text": text_val,
                "attributes": dict(sorted(child.attrib.items())),
            })
        elif tag == "includedir":
            includedirs.append(text_val)
        elif tag == "limit":
            limits.append({"name": child.get("name"), "value": text_val})
        elif tag == "listen":
            listen.append(text_val)
        elif tag == "auth":
            auth.append(text_val)
        elif tag == "type":
            bus_type = text_val
        elif tag == "user":
            user = text_val
        elif tag == "servicehelper":
            servicehelper = text_val
        elif tag == "pidfile":
            pidfile = text_val
    return {
        "policy_count": len(policies),
        "rule_count": rule_total,
        "policies": policies,
        "includes": includes,
        "includedirs": includedirs,
        "bus_type": bus_type,
        "user": user,
        "listen": listen,
        "auth": auth,
        "servicehelper": servicehelper,
        "pidfile": pidfile,
        "limits": limits,
    }


def parse_gsettings_override(text: str) -> dict:
    section = None
    entries = []
    schema_ids = set()
    profiles = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if ":" in section:
                sid, profile = section.split(":", 1)
                schema_ids.add(sid.strip())
                profiles.add(profile.strip())
            elif section:
                schema_ids.add(section)
            continue
        if "=" in line and section:
            key, value = line.split("=", 1)
            sid = section.split(":", 1)[0].strip()
            profile = section.split(":", 1)[1].strip() if ":" in section else None
            entries.append({
                "schema": sid,
                "profile": profile,
                "key": key.strip(),
                "value": value.strip(),
            })
    return {
        "schema_ids": sorted(schema_ids),
        "profiles": sorted(profiles),
        "override_count": len(entries),
        "overrides": entries,
    }


def parse_polkit_rules(text: str) -> dict:
    rule_count = len(re.findall(r"\bpolkit\.addRule\s*\(", text))
    action_ids = sorted(set(re.findall(
        r"action\.id\s*={1,3}\s*[\"']([^\"']+)[\"']", text
    )))
    groups = sorted(set(re.findall(
        r"subject\.isInGroup\s*\(\s*[\"']([^\"']+)[\"']", text
    )))
    users = sorted(set(re.findall(
        r"subject\.user\s*={1,3}\s*[\"']([^\"']+)[\"']", text
    )))
    subject_fields = sorted(set(re.findall(r"subject\.([A-Za-z_][A-Za-z0-9_]*)", text)))
    returns_yes = len(re.findall(r"polkit\.Result\.YES\b", text))
    return {
        "add_rule_count": rule_count,
        "action_ids": action_ids,
        "subject_groups": groups,
        "subject_users": users,
        "subject_fields": subject_fields,
        "yes_result_count": returns_yes,
    }


def filter_localized_sections(sections: dict) -> tuple[dict, int]:
    localized = 0
    filtered: dict[str, dict[str, list[str]]] = {}
    for sec, keys in sections.items():
        out = {}
        for key, vals in keys.items():
            if "[" in key:
                localized += len(vals)
            else:
                out[key] = vals
        filtered[sec] = out
    return filtered, localized


def classify_service(path: str, info: tarfile.TarInfo, data: bytes | None,
                     sha: str | None, size: int) -> list[dict]:
    """Classify a payload path into a public service/config interface record."""
    records: list[dict] = []
    typ = "regular" if info.isreg() else (
        "symlink" if info.issym() else ("hardlink" if info.islnk() else "other")
    )
    link_target = info.linkname if typ in ("symlink", "hardlink") else None
    if typ != "regular" and typ != "symlink":
        return records
    text = data.decode("utf-8", "replace") if data is not None else None

    # systemd unit enablement symlinks and drop-ins/units.
    for scope, base in SYSTEMD_UNIT_DIRS:
        if not path.startswith(base):
            continue
        rel = path[len(base):]
        if typ == "symlink" and "/" in rel:
            parent, child = rel.rsplit("/", 1)
            for suffix in SYSTEMD_ENABLEMENT_SUFFIXES:
                if parent.endswith(suffix) and child:
                    records.append({
                        "kind": "systemd-enablement-link",
                        "scope": scope,
                        "unit_name": child,
                        "enabled_for": parent[: -len(suffix)],
                        "enablement": suffix[1:],
                        "link_target": link_target,
                        "directory": posixpath.dirname(path),
                    })
                    return records
        if typ == "symlink" and "/" not in rel and any(rel.endswith(sfx) for sfx in SYSTEMD_UNIT_SUFFIXES):
            resolved_target = link_target
            if link_target and not link_target.startswith("/"):
                resolved_target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(path), link_target)
                )
            records.append({
                "kind": "systemd-unit-link",
                "scope": scope,
                "unit_name": rel,
                "unit_kind": rel.rsplit(".", 1)[1],
                "link_target": link_target,
                "resolved_target": resolved_target,
                "is_mask": link_target == "/dev/null",
            })
            return records
        if typ != "regular":
            continue
        if "/" not in rel and any(rel.endswith(sfx) for sfx in SYSTEMD_UNIT_SUFFIXES):
            sections = parse_keyfile(text or "")
            unit_kind = rel.rsplit(".", 1)[1]
            install = sections.get("Install", {})
            service = sections.get("Service", {})
            exec_vals = []
            for sec_keys in sections.values():
                for key, vals in sec_keys.items():
                    if key.startswith("Exec"):
                        exec_vals.extend(vals)
            records.append({
                "kind": "systemd-unit",
                "scope": scope,
                "unit_name": rel,
                "unit_kind": unit_kind,
                "description": kv_first(sections, "Unit", "Description"),
                "service_type": kv_first(sections, "Service", "Type"),
                "user": kv_first(sections, "Service", "User"),
                "restart": kv_first(sections, "Service", "Restart"),
                "bus_name": kv_first(sections, "Service", "BusName"),
                "wanted_by": split_space(" ".join(install.get("WantedBy", []))),
                "required_by": split_space(" ".join(install.get("RequiredBy", []))),
                "also": split_space(" ".join(install.get("Also", []))),
                "alias": split_space(" ".join(install.get("Alias", []))),
                "exec_start": list(service.get("ExecStart", [])),
                "exec_paths": extract_exec_paths(exec_vals),
                "sections": _ini_sections_record(sections),
            })
            return records
        if ".d/" in rel and rel.endswith(".conf") and "/" not in rel.split(".d/", 1)[0]:
            sections = parse_keyfile(text or "")
            records.append({
                "kind": "systemd-drop-in",
                "scope": scope,
                "drop_in_path": rel,
                "target_unit": rel.split(".d/", 1)[0],
                "sections": _ini_sections_record(sections),
            })
            return records
        break

    # D-Bus activation service files.
    for bus, base in DBUS_SERVICE_DIRS:
        if path.startswith(base) and "/" not in path[len(base):] and path.endswith(".service"):
            if typ == "symlink":
                records.append({
                    "kind": "dbus-service-link",
                    "bus": bus,
                    "link_target": link_target,
                })
                return records
            if typ != "regular":
                return records
            sections = parse_keyfile(text or "")
            records.append({
                "kind": "dbus-service",
                "bus": bus,
                "name": kv_first(sections, "D-BUS Service", "Name"),
                "exec": kv_first(sections, "D-BUS Service", "Exec"),
                "user": kv_first(sections, "D-BUS Service", "User"),
                "systemd_service": kv_first(sections, "D-BUS Service", "SystemdService"),
                "sections": _ini_sections_record(sections),
            })
            return records

    # D-Bus XML main configs, policy drop-ins, and interface XML.
    if typ == "regular" and path in DBUS_MAIN_CONFIGS:
        records.append({
            "kind": "dbus-main-config",
            "bus": DBUS_MAIN_CONFIGS[path],
            "config_kind": "main-config",
            **parse_dbus_busconfig(text or ""),
        })
        return records
    for bus, base in DBUS_POLICY_DIRS:
        if path.startswith(base) and path.endswith(".conf") and typ == "regular":
            records.append({
                "kind": "dbus-policy",
                "bus": bus,
                "config_kind": "policy-fragment",
                **parse_dbus_busconfig(text or ""),
            })
            return records

    if path.startswith("/usr/share/dbus-1/interfaces/") and path.endswith(".xml") and typ == "regular":
        root = ET.fromstring(text or "")
        interfaces = []
        for child in root:
            if strip_ns(child.tag) != "interface":
                continue
            iface = {
                "name": child.get("name"),
                "methods": [],
                "signals": [],
                "properties": [],
            }
            for member in child:
                mtag = strip_ns(member.tag)
                name = member.get("name")
                if mtag == "method":
                    iface["methods"].append({
                        "name": name,
                        "args": [
                            {"name": a.get("name"), "type": a.get("type"), "direction": a.get("direction")}
                            for a in member if strip_ns(a.tag) == "arg"
                        ],
                    })
                elif mtag == "signal":
                    iface["signals"].append({
                        "name": name,
                        "args": [
                            {"name": a.get("name"), "type": a.get("type")}
                            for a in member if strip_ns(a.tag) == "arg"
                        ],
                    })
                elif mtag == "property":
                    iface["properties"].append({
                        "name": name, "type": member.get("type"), "access": member.get("access"),
                    })
            interfaces.append(iface)
        records.append({"kind": "dbus-interface", "interfaces": interfaces})
        return records

    # Desktop entries, autostart entries, and Wayland/X11 session entries.
    if path.endswith(".desktop") and typ == "regular":
        sections, localized_count = filter_localized_sections(parse_keyfile(text or ""))
        desktop = sections.get("Desktop Entry", {})
        first = lambda k: (desktop.get(k) or [None])[0]
        autostart = "/autostart/" in path
        records.append({
            "kind": "autostart-entry" if autostart else "desktop-entry",
            "directory": posixpath.dirname(path),
            "desktop_id": posixpath.basename(path),
            "type": first("Type"),
            "name": first("Name"),
            "exec": first("Exec"),
            "try_exec": first("TryExec"),
            "dbus_activatable": (first("DBusActivatable") or "").lower() == "true",
            "no_display": (first("NoDisplay") or "").lower() == "true",
            "hidden": (first("Hidden") or "").lower() == "true",
            "categories": split_semicolon(first("Categories")),
            "only_show_in": split_semicolon(first("OnlyShowIn")),
            "not_show_in": split_semicolon(first("NotShowIn")),
            "localized_key_count": localized_count,
            "sections": _ini_sections_record(sections),
        })
        return records

    # xdg-desktop-portal backend descriptors.
    if path.startswith("/usr/share/xdg-desktop-portal/portals/") and path.endswith(".portal") and typ == "regular":
        sections = parse_keyfile(text or "")
        portal = sections.get("portal", {})
        records.append({
            "kind": "xdg-portal",
            "portal_name": posixpath.basename(path)[: -len(".portal")],
            "dbus_name": (portal.get("DBusName") or [None])[0],
            "interfaces": split_semicolon((portal.get("Interfaces") or [""])[0]),
            "use_in": split_semicolon((portal.get("UseIn") or [""])[0]),
            "sections": _ini_sections_record(sections),
        })
        return records

    # GNOME session descriptors.
    if path.startswith("/usr/share/gnome-session/sessions/") and path.endswith(".session") and typ == "regular":
        sections, localized_count = filter_localized_sections(parse_keyfile(text or ""))
        session = sections.get("GNOME Session", {})
        records.append({
            "kind": "gnome-session",
            "session_name": posixpath.basename(path)[: -len(".session")],
            "name": (session.get("Name") or [None])[0],
            "desktop_name": (session.get("DesktopName") or [None])[0],
            "required_components": split_semicolon((session.get("RequiredComponents") or [""])[0]),
            "required_providers": split_semicolon((session.get("RequiredProviders") or [""])[0]),
            "localized_key_count": localized_count,
            "sections": _ini_sections_record(sections),
        })
        return records

    # SysV init scripts and rc links.
    if path.startswith("/etc/init.d/") and "/" not in path[len("/etc/init.d/"):] and typ == "regular":
        lsb = {}
        in_lsb = False
        for line in (text or "").splitlines():
            s = line.strip()
            if "BEGIN INIT INFO" in s:
                in_lsb = True
                continue
            if "END INIT INFO" in s:
                in_lsb = False
                continue
            if in_lsb and s.startswith("#"):
                body = s.lstrip("#").strip()
                if ":" in body:
                    k, v = body.split(":", 1)
                    lsb[k.strip()] = v.strip()
        shebang = (text or "").splitlines()[0] if text else None
        records.append({
            "kind": "sysv-init-script",
            "script_name": posixpath.basename(path),
            "shebang": shebang,
            "executable": bool(info.mode & 0o111),
            "lsb_headers": dict(sorted(lsb.items())),
        })
        return records
    if typ == "symlink" and re.match(r"^/etc/rc[0-6S]\.d/[^/]+$", path):
        records.append({
            "kind": "sysv-init-link",
            "directory": posixpath.dirname(path),
            "service_name": posixpath.basename(path),
            "link_target": link_target,
        })
        return records

    # udev rules and hardware database fragments.
    if typ == "regular" and any(path.startswith(base) for base in UDEV_RULE_DIRS) and path.endswith(".rules"):
        logical_lines: list[str] = []
        physical_line_count = 0
        in_continuation = False
        for raw in (text or "").splitlines():
            st = raw.strip()
            if not st or st.startswith("#"):
                if in_continuation:
                    in_continuation = st.endswith("\\")
                continue
            physical_line_count += 1
            if in_continuation:
                content = st[:-1].rstrip() if st.endswith("\\") else st
                if content:
                    logical_lines[-1] = (logical_lines[-1] + " " + content).strip()
                in_continuation = st.endswith("\\")
                continue
            if st.endswith("\\"):
                logical_lines.append(st[:-1].rstrip())
                in_continuation = True
            else:
                logical_lines.append(st)
        rule_count = len(logical_lines)
        keys = set()
        for line in logical_lines:
            keys.update(re.findall(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]{1,})\s*(?:\+=|-=|:=|=)", line))
        records.append({
            "kind": "udev-rules",
            "rule_count": rule_count,
            "physical_line_count": physical_line_count,
            "rule_keys": sorted(keys),
        })
        return records
    if typ == "regular" and any(path.startswith(base) for base in UDEV_HWDB_DIRS) and path.endswith(".hwdb"):
        entry_count = sum(
            1 for line in (text or "").splitlines()
            if line.strip() and not line.lstrip().startswith("#") and "=" in line
        )
        records.append({"kind": "udev-hwdb", "entry_count": entry_count})
        return records

    # systemd-style configuration fragments and their symlinks.
    if path.endswith(".conf") and typ in ("regular", "symlink"):
        for base, ftype in CONFIG_FRAGMENT_DIRS.items():
            if path.startswith(base) and "/" not in path[len(base):]:
                if typ == "symlink":
                    resolved = link_target
                    if link_target and not link_target.startswith("/"):
                        resolved = posixpath.normpath(
                            posixpath.join(posixpath.dirname(path), link_target)
                        )
                    records.append({
                        "kind": "config-fragment-link",
                        "fragment_type": ftype,
                        "link_target": link_target,
                        "resolved_target": resolved,
                    })
                    return records
                entries = [
                    line.strip() for line in (text or "").splitlines()
                    if line.strip() and not line.lstrip().startswith(("#", ";"))
                ]
                records.append({
                    "kind": "config-fragment",
                    "fragment_type": ftype,
                    "entry_count": len(entries),
                    "entries": entries,
                })
                return records

    # Polkit action policy XML and JavaScript rules (static text extraction only).
    if path.startswith("/usr/share/polkit-1/actions/") and path.endswith(".policy") and typ == "regular":
        root = ET.fromstring(text or "")
        actions = []
        for child in root:
            if strip_ns(child.tag) == "action":
                actions.append(child.get("id"))
        records.append({
            "kind": "polkit-policy",
            "action_ids": sorted(a for a in actions if a),
            "action_count": len(actions),
        })
        return records
    if path.startswith("/usr/share/polkit-1/rules.d/") and typ in ("regular", "symlink"):
        fname = posixpath.basename(path)
        if typ == "symlink":
            records.append({
                "kind": "polkit-rules-link",
                "file_name": fname,
                "link_target": link_target,
                "is_example": bool(link_target and link_target.endswith(".example")),
            })
            return records
        records.append({
            "kind": "polkit-rules",
            "file_name": fname,
            "is_example": fname.endswith(".rules.example"),
            **parse_polkit_rules(text or ""),
        })
        return records

    # GSettings schema XML and override files (public configuration interface).
    if path.startswith("/usr/share/glib-2.0/schemas/") and path.endswith(".gschema.override") and typ in ("regular", "symlink"):
        if typ == "symlink":
            records.append({
                "kind": "gsettings-override-link",
                "file_name": posixpath.basename(path),
                "link_target": link_target,
            })
            return records
        records.append({
            "kind": "gsettings-override",
            "file_name": posixpath.basename(path),
            **parse_gsettings_override(text or ""),
        })
        return records
    if path.startswith("/usr/share/glib-2.0/schemas/") and path.endswith(".gschema.xml") and typ == "regular":
        root = ET.fromstring(text or "")
        schemas = []
        key_total = 0
        for child in root:
            if strip_ns(child.tag) != "schema":
                continue
            keys = []
            for member in child:
                if strip_ns(member.tag) == "key":
                    name = member.get("name")
                    keys.append({"name": name, "type": member.get("type")})
                    key_total += 1
            schemas.append({
                "id": child.get("id"),
                "path": child.get("path"),
                "keys": keys,
            })
        records.append({
            "kind": "gsettings-schema",
            "schema_ids": sorted(s["id"] for s in schemas if s["id"]),
            "schemas": sorted(schemas, key=lambda s: s["id"] or ""),
            "schema_count": len(schemas),
            "key_count": key_total,
        })
        return records

    return records


def analyze_deb(entry: dict, deb_path: Path) -> dict:
    """Statically analyze one verified .deb and return all extracted records."""
    raw = deb_path.read_bytes()
    members = debstatic.parse_ar(raw)
    control_members = [n for n in members if n.startswith("control.tar")]
    data_members = [n for n in members if n.startswith("data.tar")]
    if len(control_members) != 1 or len(data_members) != 1:
        raise debstatic.DebFormatError(
            f"{deb_path.name}: expected one control.tar and one data.tar member"
        )
    if "debian-binary" not in members or not members["debian-binary"].startswith(b"2."):
        raise debstatic.DebFormatError(f"{deb_path.name}: missing/invalid debian-binary")
    iid = entry["inventory_id"]
    pkg = entry["package"]
    version = entry["version"]
    arch = entry["architecture"]

    control_fields = {}
    conffiles: list[str] = []
    control_tar_names: list[str] = []
    with debstatic.open_member_tar(control_members[0], members[control_members[0]]) as ctf:
        control_tar_names = sorted(m.name for m in ctf.getmembers())
        for m in ctf:
            n = normalize_tar_path(m.name)
            if not m.isreg():
                continue
            if n == "/control":
                cbytes = ctf.extractfile(m).read()
                control_fields = debstatic.parse_control_text(cbytes)
                control_sha = hashlib.sha256(cbytes).hexdigest()
                control_bytes = len(cbytes)
            elif n == "/conffiles":
                conffiles = sorted({
                    line.strip() for line in ctf.extractfile(m).read().decode("utf-8").splitlines()
                    if line.strip()
                })
    if not control_fields:
        raise debstatic.DebFormatError(f"{deb_path.name}: missing control file")
    for key, want in (("Package", pkg), ("Version", version), ("Architecture", arch)):
        if control_fields.get(key) != want:
            raise debstatic.DebFormatError(
                f"{deb_path.name}: control {key}={control_fields.get(key)!r} != inventory {want!r}"
            )

    files: list[dict] = []
    elf_records: list[dict] = []
    symbol_records: list[dict] = []
    header_records: list[dict] = []
    service_records: list[dict] = []
    license_records: list[dict] = []
    dir_count = 0
    file_type_counts = collections.Counter()
    conffile_set = set(conffiles)

    with debstatic.open_member_tar(data_members[0], members[data_members[0]]) as dtf:
        for info in dtf:
            path = normalize_tar_path(info.name)
            if not path:
                continue
            if info.isdir():
                dir_count += 1
                continue
            if info.isreg():
                fobj = dtf.extractfile(info)
                data = fobj.read() if fobj is not None else b""
                size = len(data)
                sha = hashlib.sha256(data).hexdigest()
                rec = {
                    "path": path,
                    "type": "regular",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "size": size,
                    "sha256": sha,
                    "is_conffile": path in conffile_set,
                }
            elif info.issym():
                data = None
                size = 0
                sha = None
                rec = {
                    "path": path,
                    "type": "symlink",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "link_target": info.linkname,
                    "is_conffile": path in conffile_set,
                }
            elif info.islnk():
                data = None
                size = 0
                sha = None
                target = normalize_tar_path(info.linkname)
                rec = {
                    "path": path,
                    "type": "hardlink",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "link_target": target,
                    "is_conffile": path in conffile_set,
                }
            else:
                data = None
                size = 0
                sha = None
                rec = {
                    "path": path,
                    "type": "special",
                    "mode": f"{info.mode & 0o7777:04o}",
                    "is_conffile": path in conffile_set,
                }
            rec["inventory_id"] = iid
            rec["package"] = pkg
            files.append(rec)
            file_type_counts[rec["type"]] += 1

            if info.isreg() and data is not None:
                if data[:4] == b"\x7fELF":
                    meta, symbols = debstatic.parse_elf(data)
                    elf_rec = {
                        "inventory_id": iid,
                        "package": pkg,
                        "path": path,
                        "sha256": sha,
                        "bytes": size,
                        "mode": rec["mode"],
                        **meta,
                    }
                    elf_records.append(elf_rec)
                    for sym in symbols:
                        symbol_records.append({
                            "inventory_id": iid,
                            "package": pkg,
                            "path": path,
                            "name": sym["name"],
                            "version": sym["version"],
                            "version_hidden": sym["version_hidden"],
                            "version_file": sym["version_file"],
                            "version_source": sym["version_source"],
                            "version_definition_symbol": sym["version_definition_symbol"],
                            "copy_relocation": sym["copy_relocation"],
                            "binding": sym["binding"],
                            "type": sym["type"],
                            "visibility": sym["visibility"],
                            "defined": sym["defined"],
                            "size": sym["size"],
                        })
                if path.startswith("/usr/include/") and path.endswith(".h"):
                    header_records.append({
                        "inventory_id": iid,
                        "package": pkg,
                        "path": path,
                        "bytes": size,
                        "sha256": sha,
                    })
                if re.fullmatch(r"/usr/share/doc/[^/]+/copyright", path):
                    parsed = parse_license_text(data)
                    safe_version = version.replace(":", "_")
                    doc_pkg = path.split("/")[3]
                    stored_name = f"{pkg}__{safe_version}__{arch}__{doc_pkg}.copyright"
                    license_records.append({
                        "inventory_id": iid,
                        "package": pkg,
                        "path": path,
                        "sha256": sha,
                        "bytes": size,
                        "format": parsed["format"],
                        "license_expressions": parsed["license_expressions"],
                        "copyright_lines": parsed["copyright_lines"],
                        "license_hints": parsed["license_hints"],
                        "stored_path": f"licenses/{stored_name}",
                        "_text": data,
                    })
            for svc in classify_service(path, info, data, sha, size):
                svc_rec = {
                    "inventory_id": iid,
                    "package": pkg,
                    "path": path,
                    "sha256": sha if info.isreg() else None,
                    "bytes": size if info.isreg() else 0,
                    **svc,
                }
                service_records.append(svc_rec)

    files.sort(key=lambda r: r["path"])
    elf_records.sort(key=lambda r: r["path"])
    symbol_records.sort(key=lambda r: (
        r["path"], r["name"], r["version"] or "", not r["defined"],
        r["binding"], r["type"], r["version_file"] or "",
    ))
    header_records.sort(key=lambda r: r["path"])
    service_records.sort(key=lambda r: (r["path"], r["kind"]))
    license_records.sort(key=lambda r: r["path"])

    license_summaries = []
    for lr in license_records:
        license_summaries.append({
            "path": lr["path"],
            "sha256": lr["sha256"],
            "bytes": lr["bytes"],
            "stored_path": lr["stored_path"],
            "format": lr["format"],
            "license_expressions": lr["license_expressions"],
            "license_hints": lr["license_hints"],
            "copyright_lines": lr["copyright_lines"],
        })

    inferred_control_diffs = {
        key: {"deb_control": control_fields.get(key), "inventory_field": entry.get("inventory_fields", {}).get(key)}
        for key in sorted(set(control_fields) & set(entry.get("inventory_fields", {})))
        if control_fields.get(key) != entry["inventory_fields"].get(key)
    }

    package_rec = {
        "inventory_id": iid,
        "package": pkg,
        "version": version,
        "architecture": arch,
        "categories": entry["categories"],
        "source": entry["source"],
        "inventory_filename": entry["inventory_filename"],
        "inventory_sha256": entry["inventory_sha256"],
        "inventory_size_bytes": entry["inventory_size_bytes"],
        "inventory_record_sha256": entry["inventory_record_sha256"],
        "origins": entry["origins"],
        "selected_origin": entry["selected_origin"],
        "url": entry["url"],
        "deb_path": entry["deb_path"],
        "section": entry["section"],
        "priority": entry["priority"],
        "deb_sha256": entry["inventory_sha256"],
        "deb_bytes": entry["inventory_size_bytes"],
        "control_sha256": control_sha,
        "control_bytes": control_bytes,
        "control_fields": dict(sorted(control_fields.items())),
        "control_vs_inventory_field_differences": inferred_control_diffs,
        "control_members": control_tar_names,
        "maintainer_scripts_not_executed": True,
        "conffiles": conffiles,
        "counts": {
            "files": len(files),
            "directories": dir_count,
            "regular_files": file_type_counts["regular"],
            "symlinks": file_type_counts["symlink"],
            "hardlinks": file_type_counts["hardlink"],
            "special_files": file_type_counts["special"],
            "elf_objects": len(elf_records),
            "elf_classifications": dict(sorted(collections.Counter(
                e["elf_classification"] for e in elf_records
            ).items())),
            "shared_objects_with_soname": sum(
                1 for e in elf_records
                if e["elf_classification"] == "shared-object" and e["soname"]
            ),
            "elf_with_interpreter": sum(1 for e in elf_records if e["interpreter"]),
            "symbols_defined": sum(1 for s in symbol_records if s["defined"]),
            "symbols_defined_versioned": sum(
                1 for s in symbol_records if s["defined"] and s["version"]
            ),
            "symbols_defined_unversioned": sum(
                1 for s in symbol_records if s["defined"] and not s["version"]
            ),
            "symbols_defined_copy_relocations": sum(
                1 for s in symbol_records if s["defined"] and s["copy_relocation"]
            ),
            "symbols_defined_version_definition_markers": sum(
                1 for s in symbol_records if s["version_definition_symbol"]
            ),
            "symbols_imported": sum(1 for s in symbol_records if not s["defined"]),
            "headers": len(header_records),
            "services": len(service_records),
            "license_files": len(license_summaries),
        },
        "elf_sonames": sorted({e["soname"] for e in elf_records if e["soname"]}),
        "interpreters": sorted({e["interpreter"] for e in elf_records if e["interpreter"]}),
        "license_files": license_summaries,
    }
    return {
        "package": package_rec,
        "files": files,
        "elf": elf_records,
        "symbols": symbol_records,
        "headers": header_records,
        "services": service_records,
        "licenses": license_records,
    }


def load_and_verify_inputs(inventory_dir: Path = DEFAULT_INVENTORY,
                           debs_lock_path: Path = fetch_debs.LOCK_PATH) -> dict:
    info = fetch_debs.verify_inventory(inventory_dir)
    selection = fetch_debs.load_selection()
    selection_sha = fetch_debs.sha256_file(fetch_debs.SELECTION_PATH)
    if not debs_lock_path.is_file():
        raise RuntimeError(f"missing {debs_lock_path}; run compatibility/scripts/fetch_debs.py --download")
    lock = fetch_debs.read_json(debs_lock_path)
    if lock.get("schema") != 1 or lock.get("type") != "compatibility_deb_lock":
        raise RuntimeError("unexpected debs.lock.json schema/type")
    if lock.get("target") != info["target"]:
        raise RuntimeError("debs.lock.json target differs from inventory target")
    expected_inputs = {
        "inventory_sources_lock": {
            "path": "inventory/sources.lock.json",
            "sha256": info["sources_lock_sha256"],
        },
        "inventory_index": {
            "path": "inventory/dist/inventory.jsonl.gz",
            "sha256": info["index_sha256"],
            "bytes": info["index_bytes"],
        },
        "selection": {
            "path": "selection.json",
            "sha256": selection_sha,
        },
    }
    if lock.get("inputs") != expected_inputs:
        raise RuntimeError("debs.lock.json inputs differ from current selection/inventory")
    records = fetch_debs.load_selected_records(inventory_dir, selection)
    lock_by_id = {e["inventory_id"]: e for e in lock.get("packages", [])}
    selection_by_id = {e["inventory_id"]: e for e in selection["packages"]}
    if set(lock_by_id) != set(selection_by_id):
        raise RuntimeError("debs.lock.json package set differs from selection.json")
    entries = []
    for iid in sorted(lock_by_id):
        entry = lock_by_id[iid]
        rec = records[iid]
        sel = selection_by_id[iid]
        if entry.get("inventory_record_sha256") != fetch_debs.canonical_record_sha256(rec):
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
        if entry.get("categories") != sorted(sel["categories"]):
            raise RuntimeError(f"selection categories mismatch for {iid}")
        if entry.get("origins") != sorted(rec.get("origins", []), key=lambda o: (o["suite"], o["component"])):
            raise RuntimeError(f"inventory origins mismatch for {iid}")
        matching_origins = [
            o for o in rec.get("origins", [])
            if o.get("filename") == rec.get("filename") and o.get("sha256") == rec.get("sha256")
        ]
        if not matching_origins or entry.get("selected_origin") != matching_origins[0]:
            raise RuntimeError(f"inventory selected_origin mismatch for {iid}")
        snapshot_url = info["target"]["snapshot_url"].rstrip("/")
        expected_url = f"{snapshot_url}/{rec['filename'].lstrip('/')}"
        if entry.get("url") != expected_url:
            raise RuntimeError(f"pinned snapshot URL mismatch for {iid}")
        expected_path = f"primary/debs/{Path(rec['filename']).name}"
        if entry.get("deb_path") != expected_path:
            raise RuntimeError(f"deb_path mismatch for {iid}")
        # Attach inventory fields transiently for control-vs-index comparison.
        entry = dict(entry)
        entry["inventory_fields"] = rec.get("fields", {})
        deb_path = ROOT / entry["deb_path"]
        fetch_debs.verify_deb_file(deb_path, entry, root=ROOT)
        entries.append(entry)
    if lock.get("package_count") != len(entries):
        raise RuntimeError("debs.lock.json package_count mismatch")
    if lock.get("total_bytes") != sum(e["inventory_size_bytes"] for e in entries):
        raise RuntimeError("debs.lock.json total_bytes mismatch")
    return {
        "info": info,
        "selection": selection,
        "selection_sha256": selection_sha,
        "debs_lock": lock,
        "debs_lock_sha256": fetch_debs.sha256_file(debs_lock_path),
        "entries": entries,
    }


def validate_criteria(criteria: dict, datasets: dict) -> dict:
    """Validate behavioral criteria references against extracted interfaces."""
    if criteria.get("schema") != 1 or criteria.get("type") != "compatibility_behavior_criteria":
        raise RuntimeError("unexpected criteria schema/type")
    if criteria.get("executed") is not False:
        raise RuntimeError("criteria must document that they are not executed here")
    paths = {(r["inventory_id"], r["path"]) for r in datasets["files"]}
    elf_paths = {(r["inventory_id"], r["path"]) for r in datasets["elf"]}
    symbols = {(r["inventory_id"], r["path"], r["name"], r["version"])
               for r in datasets["symbols"] if r["defined"]}
    services = {(r["inventory_id"], r["path"], r["kind"]) for r in datasets["services"]}
    sel_paths = set(paths)
    seen_ids = set()
    ref_count = 0
    for c in criteria.get("criteria", []):
        cid = c.get("id")
        if not cid or cid in seen_ids:
            raise RuntimeError(f"missing or duplicate criteria id {cid!r}")
        seen_ids.add(cid)
        if not c.get("title") or not c.get("acceptance"):
            raise RuntimeError(f"criteria {cid} missing title/acceptance")
        refs = c.get("interface_refs", [])
        if not refs:
            raise RuntimeError(f"criteria {cid} has no interface_refs")
        for ref in refs:
            ref_count += 1
            kind = ref.get("kind")
            iid = ref.get("inventory_id")
            if iid not in {e["inventory_id"] for e in datasets["packages"]}:
                raise RuntimeError(f"criteria {cid} references unknown inventory_id {iid}")
            if kind == "path":
                if (iid, ref.get("path")) not in sel_paths:
                    raise RuntimeError(f"criteria {cid} references missing path {ref}")
            elif kind == "elf":
                if (iid, ref.get("path")) not in elf_paths:
                    raise RuntimeError(f"criteria {cid} references missing ELF {ref}")
            elif kind == "symbol":
                key = (iid, ref.get("path"), ref.get("symbol"), ref.get("version"))
                if key not in symbols:
                    raise RuntimeError(f"criteria {cid} references missing exported symbol {ref}")
            elif kind == "service":
                key = (iid, ref.get("path"), ref.get("service_kind"))
                if key not in services:
                    raise RuntimeError(f"criteria {cid} references missing service {ref}")
            else:
                raise RuntimeError(f"criteria {cid} has unknown ref kind {kind!r}")
    if not criteria.get("criteria"):
        raise RuntimeError("criteria list is empty")
    return {"criteria_count": len(criteria["criteria"]), "reference_count": ref_count}


def build_path_index(files: list[dict]) -> dict[str, list[dict]]:
    by_path: dict[str, list[dict]] = {}
    for f in files:
        by_path.setdefault(f["path"], []).append(f)
    return by_path


def resolve_payload_path(path: str | None, by_path: dict[str, list[dict]]) -> str | None:
    """Resolve symlinks across the selected payload path set (no filesystem access)."""
    if not path or not path.startswith("/"):
        return None
    current = posixpath.normpath(path)
    seen: set[str] = set()
    while current not in seen:
        seen.add(current)
        entries = by_path.get(current)
        if entries:
            if any(f["type"] in ("regular", "hardlink") for f in entries):
                return current
            symlinks = [f for f in entries if f["type"] == "symlink"]
            if symlinks:
                target = symlinks[0].get("link_target") or ""
                if not target:
                    return None
                if target.startswith("/"):
                    current = posixpath.normpath(target)
                else:
                    current = posixpath.normpath(
                        posixpath.join(posixpath.dirname(current), target)
                    )
                continue
            return current
        parts = current.split("/")
        resolved_prefix = False
        for n in range(len(parts) - 1, 0, -1):
            prefix = "/" + "/".join(parts[1:n])
            if not prefix or prefix == "/":
                continue
            prefix_entries = by_path.get(prefix)
            if not prefix_entries:
                continue
            symlinks = [f for f in prefix_entries if f["type"] == "symlink"]
            if not symlinks:
                return None
            target = symlinks[0].get("link_target") or ""
            if not target:
                return None
            if target.startswith("/"):
                resolved_prefix = posixpath.normpath(target)
            else:
                resolved_prefix = posixpath.normpath(
                    posixpath.join(posixpath.dirname(prefix), target)
                )
            rest = parts[n:]
            current = posixpath.normpath(posixpath.join(resolved_prefix, *rest)) if rest else resolved_prefix
            resolved_prefix = True
            break
        if not resolved_prefix:
            return None
    return None


def summarize_service_exec_references(services: list[dict], files: list[dict]) -> dict:
    by_path = build_path_index(files)
    references = []
    for s in services:
        raw_paths: list[str] = []
        if s.get("kind") == "dbus-service" and s.get("exec"):
            parts = s["exec"].split()
            if parts and parts[0].startswith("/"):
                raw_paths.append(parts[0])
        elif s.get("kind") == "systemd-unit":
            raw_paths.extend(s.get("exec_paths", []))
        for raw in raw_paths:
            resolved = resolve_payload_path(raw, by_path)
            resolved_entries = by_path.get(resolved, []) if resolved else []
            present = any(f["type"] in ("regular", "hardlink") for f in resolved_entries)
            references.append({
                "service_inventory_id": s["inventory_id"],
                "service_package": s["package"],
                "service_kind": s["kind"],
                "service_path": s["path"],
                "exec_path": raw,
                "resolved_path": resolved,
                "resolved_in_slice": present,
            })
    references.sort(key=lambda r: (
        r["service_inventory_id"], r["service_path"], r["exec_path"],
        r["resolved_path"] or "",
    ))
    unresolved = [r for r in references if not r["resolved_in_slice"]]
    return {
        "total": len(references),
        "resolved_in_slice": len(references) - len(unresolved),
        "unresolved_in_slice": len(unresolved),
        "unresolved_references": unresolved,
    }


def resolve_cross_package_licenses(analysis: dict) -> None:
    """Resolve /usr/share/doc symlinks to copyright files from other selected packages."""
    copyright_index: dict[str, dict] = {}
    for res in analysis.values():
        for lr in res["licenses"]:
            copyright_index[lr["path"]] = {
                "source_inventory_id": lr["inventory_id"],
                "source_package": lr["package"],
                "path": lr["path"],
                "sha256": lr["sha256"],
                "bytes": lr["bytes"],
                "stored_path": lr["stored_path"],
                "format": lr["format"],
                "license_expressions": lr["license_expressions"],
                "license_hints": lr["license_hints"],
            }
    for res in analysis.values():
        pkg = res["package"]
        resolved = []
        for f in res["files"]:
            if f["type"] != "symlink":
                continue
            path = f["path"]
            target = f.get("link_target") or ""
            if not target or not path.startswith("/usr/share/doc/"):
                continue
            candidate = None
            if path.count("/") == 4:  # symlinked doc directory /usr/share/doc/<pkg>
                base = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                candidate = base.rstrip("/") + "/copyright"
            elif path.count("/") == 5 and path.endswith("/copyright"):
                candidate = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            if candidate and candidate in copyright_index:
                cinfo = copyright_index[candidate]
                resolved.append({
                    "doc_path": path,
                    "doc_link_target": target,
                    "copyright_path": candidate,
                    "source_inventory_id": cinfo["source_inventory_id"],
                    "source_package": cinfo["source_package"],
                    "sha256": cinfo["sha256"],
                    "bytes": cinfo["bytes"],
                    "stored_path": cinfo["stored_path"],
                    "format": cinfo["format"],
                    "license_expressions": cinfo["license_expressions"],
                    "license_hints": cinfo["license_hints"],
                })
        dedup = {}
        for r in resolved:
            dedup[(r["doc_path"], r["copyright_path"])] = r
        pkg["resolved_license_attribution"] = [dedup[k] for k in sorted(dedup)]
        pkg["counts"]["resolved_license_files"] = len(pkg["resolved_license_attribution"])


def build(out_dir: Path = DEFAULT_OUT, inventory_dir: Path = DEFAULT_INVENTORY,
          debs_lock_path: Path = fetch_debs.LOCK_PATH) -> dict:
    inputs = load_and_verify_inputs(inventory_dir, debs_lock_path)
    entries = inputs["entries"]
    analysis = {}
    for entry in entries:
        res = analyze_deb(entry, ROOT / entry["deb_path"])
        analysis[entry["inventory_id"]] = res
    resolve_cross_package_licenses(analysis)

    packages = [analysis[e["inventory_id"]]["package"] for e in entries]
    packages.sort(key=lambda r: r["inventory_id"])
    files = sorted(
        (r for p in analysis.values() for r in p["files"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )
    elf_records = sorted(
        (r for p in analysis.values() for r in p["elf"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )
    symbols = sorted(
        (r for p in analysis.values() for r in p["symbols"]),
        key=lambda r: (r["inventory_id"], r["path"], r["name"], r["version"] or "",
                       r["version_file"] or "", r["version_source"] or "", r["defined"],
                       r["copy_relocation"], r["version_definition_symbol"],
                       r["binding"], r["type"]),
    )
    headers = sorted(
        (r for p in analysis.values() for r in p["headers"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )
    services = sorted(
        (r for p in analysis.values() for r in p["services"]),
        key=lambda r: (r["inventory_id"], r["path"], r["kind"]),
    )
    license_records = sorted(
        (r for p in analysis.values() for r in p["licenses"]),
        key=lambda r: (r["inventory_id"], r["path"]),
    )

    criteria = fetch_debs.read_json(CRITERIA_PATH) if CRITERIA_PATH.is_file() else None
    if criteria is None:
        raise RuntimeError(f"missing behavioral criteria file {CRITERIA_PATH}")

    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, dict] = {}

    outputs["packages.jsonl.gz"] = write_jsonl_gz(out_dir / "packages.jsonl.gz", packages)
    outputs["files.jsonl.gz"] = write_jsonl_gz(out_dir / "files.jsonl.gz", files)
    outputs["elf.jsonl.gz"] = write_jsonl_gz(out_dir / "elf.jsonl.gz", elf_records)
    outputs["symbols.jsonl.gz"] = write_jsonl_gz(out_dir / "symbols.jsonl.gz", symbols)
    outputs["headers.jsonl.gz"] = write_jsonl_gz(out_dir / "headers.jsonl.gz", headers)
    outputs["services.jsonl.gz"] = write_jsonl_gz(out_dir / "services.jsonl.gz", services)

    for lr in license_records:
        text = lr.pop("_text")
        stored_path = out_dir / lr["stored_path"]
        stored_path.parent.mkdir(parents=True, exist_ok=True)
        stored_path.write_bytes(text)
        rel = lr["stored_path"]
        outputs[rel] = {
            "path": rel,
            "sha256": hashlib.sha256(text).hexdigest(),
            "bytes": len(text),
        }
    outputs["licenses.jsonl.gz"] = write_jsonl_gz(out_dir / "licenses.jsonl.gz", license_records)

    datasets = {
        "packages": packages,
        "files": files,
        "elf": elf_records,
        "symbols": symbols,
        "headers": headers,
        "services": services,
        "licenses": license_records,
    }
    criteria_stats = validate_criteria(criteria, datasets)
    outputs["behavior_criteria.json"] = write_json(out_dir / "behavior_criteria.json", criteria)

    category_counts = collections.Counter()
    for p in packages:
        for cat in p["categories"]:
            category_counts[cat] += 1
    file_type_counts = collections.Counter(r["type"] for r in files)
    service_kind_counts = collections.Counter(r["kind"] for r in services)
    symbol_counts = {
        "total": len(symbols),
        "exported": sum(1 for s in symbols if s["defined"]),
        "imported": sum(1 for s in symbols if not s["defined"]),
        "exported_versioned": sum(1 for s in symbols if s["defined"] and s["version"]),
        "exported_unversioned": sum(1 for s in symbols if s["defined"] and not s["version"]),
        "exported_hidden_version": sum(1 for s in symbols if s["defined"] and s["version_hidden"]),
        "defined_copy_relocations": sum(
            1 for s in symbols if s["defined"] and s["copy_relocation"]
        ),
        "defined_version_definition_symbols": sum(
            1 for s in symbols if s["version_definition_symbol"]
        ),
        "defined_versioned_by_source": {
            source: sum(
                1 for s in symbols
                if s["defined"] and s["version"] and s["version_source"] == source
            )
            for source in ("verdef", "verneed")
        },
    }
    elf_class_counts = collections.Counter(r["elf_classification"] for r in elf_records)
    pie_records = [r for r in elf_records if r["elf_classification"] == "pie-executable"]
    shared_records = [r for r in elf_records if r["elf_classification"] == "shared-object"]
    elf_summary = {
        "elf_objects": len(elf_records),
        "relocatable_objects": elf_class_counts["relocatable"],
        "executable_objects": elf_class_counts["executable"],
        "pie_executables": elf_class_counts["pie-executable"],
        "shared_objects": elf_class_counts["shared-object"],
        "core_objects": elf_class_counts["core"],
        "other_objects": elf_class_counts["other"],
        "with_soname": sum(1 for r in elf_records if r["soname"]),
        "with_interpreter": sum(1 for r in elf_records if r["interpreter"]),
        "executable_type": sum(1 for r in elf_records if r["elf_type"] == "EXEC"),
        "dynamic_type": sum(1 for r in elf_records if r["elf_type"] == "DYN"),
        "unique_sonames": len({r["soname"] for r in elf_records if r["soname"]}),
        "interpreters": sorted({r["interpreter"] for r in elf_records if r["interpreter"]}),
        "pie_without_interpreter": sum(1 for r in pie_records if not r["interpreter"]),
        "pie_with_interpreter": sum(1 for r in pie_records if r["interpreter"]),
        "shared_objects_with_interpreter": sum(1 for r in shared_records if r["interpreter"]),
        "shared_objects_with_soname": sum(1 for r in shared_records if r["soname"]),
        "shared_objects_without_soname": sum(1 for r in shared_records if not r["soname"]),
    }
    service_exec_references = summarize_service_exec_references(services, files)
    license_formats = collections.Counter(r["format"] for r in license_records)
    license_expr_counter = collections.Counter()
    for r in license_records:
        for expr in r["license_expressions"]:
            license_expr_counter[expr] += 1
    packages_with_direct_copyright = sum(1 for p in packages if p["license_files"])
    packages_with_resolved_copyright = sum(
        1 for p in packages if p["license_files"] or p.get("resolved_license_attribution")
    )
    freeform_licenses = [r for r in license_records if r["format"] == "freeform"]
    freeform_with_copyright_lines = sum(1 for r in freeform_licenses if r["copyright_lines"])

    summary = {
        "schema": SCHEMA,
        "type": "compatibility_summary",
        "target": inputs["info"]["target"],
        "inputs": {
            "inventory_sources_lock_sha256": inputs["info"]["sources_lock_sha256"],
            "inventory_index_sha256": inputs["info"]["index_sha256"],
            "selection_sha256": inputs["selection_sha256"],
            "debs_lock_sha256": inputs["debs_lock_sha256"],
            "criteria_sha256": fetch_debs.sha256_file(CRITERIA_PATH),
        },
        "counts": {
            "packages": len(packages),
            "deb_total_bytes": sum(p["deb_bytes"] for p in packages),
            "categories": {k: category_counts[k] for k in sorted(category_counts)},
            "files": len(files),
            "file_types": {k: file_type_counts[k] for k in sorted(file_type_counts)},
            "directories": sum(p["counts"]["directories"] for p in packages),
            "elf": elf_summary,
            "symbols": symbol_counts,
            "headers": len(headers),
            "services": len(services),
            "service_kinds": {k: service_kind_counts[k] for k in sorted(service_kind_counts)},
            "service_exec_references": service_exec_references,
            "licenses": {
                "copyright_files": len(license_records),
                "packages_with_direct_copyright": packages_with_direct_copyright,
                "packages_with_resolved_copyright": packages_with_resolved_copyright,
                "resolved_attributions": sum(len(p["resolved_license_attribution"]) for p in packages),
                "formats": {k: license_formats[k] for k in sorted(license_formats)},
                "dep5_packages": sum(
                    1 for p in packages if any(l["format"] == "dep5" for l in p["license_files"])
                ),
                "with_parsed_license_expression": sum(
                    1 for r in license_records if r["license_expressions"]
                ),
                "freeform_with_copyright_lines": freeform_with_copyright_lines,
                "freeform_copyright_line_total": sum(
                    len(r["copyright_lines"]) for r in freeform_licenses
                ),
                "byte_total": sum(r["bytes"] for r in license_records),
                "expressions": {k: license_expr_counter[k] for k in sorted(license_expr_counter)},
            },
            "behavior_criteria": criteria_stats,
        },
        "packages": [
            {
                "inventory_id": p["inventory_id"],
                "package": p["package"],
                "version": p["version"],
                "architecture": p["architecture"],
                "categories": p["categories"],
                "counts": p["counts"],
                "source": p["source"],
                "selected_origin": p["selected_origin"],
            }
            for p in packages
        ],
    }
    outputs["summary.json"] = write_json(out_dir / "summary.json", summary)

    gap_list = [
        {
            "id": "C-GAP-SCOPE-01",
            "severity": "medium",
            "category": "scope",
            "observed": {
                "packages": len(packages),
                "categories": sorted(category_counts),
                "service_exec_references": {
                    "total": service_exec_references["total"],
                    "resolved_in_slice": service_exec_references["resolved_in_slice"],
                    "unresolved_in_slice": service_exec_references["unresolved_in_slice"],
                },
            },
            "root_cause": "Initial scope is the hand-pinned package slice in selection.json (see summary counts), not the full Ubuntu rootfs, snaps, or other architectures. Some selected services reference Exec paths outside the slice (for example gdm.service helpers, gjs/extension helpers and locale utilities); these are dependency-closure gaps, not missing selected paths or portal activation failures. See summary.json#/counts/service_exec_references/unresolved_references for exact paths.",
            "closure": "Expand selection.json to closure-relevant packages per edition and include snap/channel origins separately; re-check service Exec references after expanding dependency closure.",
        },
        {
            "id": "C-GAP-FILES-01",
            "severity": "medium",
            "category": "interfaces",
            "observed": {"files": len(files), "headers": len(headers), "elf_objects": len(elf_records)},
            "root_cause": "Contents indexes were not fetched; file ownership is known only for the selected .deb payloads, and paths cover the full payload (including /etc, /var and merged-/usr root symlinks, not only /usr). Directory totals exclude each package's root '.' tar entry (archive content listings commonly include that root entry). Headers are enumerated but C/C++ declarations are not parsed.",
            "closure": "Fetch signed Contents indexes for global ownership; parse public header declarations and generated ABI summaries per library.",
        },
        {
            "id": "C-GAP-ABI-01",
            "severity": "medium",
            "category": "abi",
            "observed": {
                "symbols": symbol_counts,
                "needed_resolution": False,
                "abi_compatibility_verdicts": False,
            },
            "root_cause": "Dynamic symbol definitions/imports, GNU versions (including VERNEED version/file for defined copy relocations), version_definition_symbol markers, SONAME and DT_NEEDED are extracted statically, along with ELF PIE/shared/relocatable classification. Transitive dependency closure, symbol-type layout/offset compatibility, C++ ABI/exception/RTTI behavior, TLS, and runtime relocation semantics are still not computed or executed.",
            "closure": "Build an import-vs-export symbol closure per package set, compare data/type sizes via debug/BTF or header analysis, and execute ABI conformance tests on a test VM.",
        },
        {
            "id": "C-GAP-SERVICES-01",
            "severity": "medium",
            "category": "behavior",
            "observed": {
                "services": len(services),
                "service_kinds": {k: service_kind_counts[k] for k in sorted(service_kind_counts)},
                "behavioral_tests_executed": False,
            },
            "root_cause": "Unit/D-Bus/desktop/session/portal/udev/gsettings/polkit-service configurations are extracted as static metadata, now including direct systemd unit alias/mask symlinks, polkit .rules text fields, D-Bus main configs/includes, GSettings overrides and config-fragment symlinks. Ordering, socket activation, policy/JS rule execution, display-manager and session startup behavior remain unexecuted and are documented as criteria.",
            "closure": "Run the behavioral criteria in BEHAVIOR.md on a disposable VM/boot image and attach logs/results to each criterion.",
        },
        {
            "id": "C-GAP-LICENSE-01",
            "severity": "medium",
            "category": "license",
            "observed": {
                "packages": len(packages),
                "packages_with_direct_copyright": packages_with_direct_copyright,
                "packages_with_resolved_copyright": packages_with_resolved_copyright,
                "dep5_parsed": license_formats["dep5"],
                "freeform_parsed": license_formats["freeform"],
                "freeform_with_copyright_lines": freeform_with_copyright_lines,
                "expression_coverage": sum(1 for r in license_records if r["license_expressions"]),
            },
            "root_cause": "Copyright files in /usr/share/doc are extracted and hashed, with symlinked doc directories resolved only within the selected package set. DEP-5 fields are parsed structurally; freeform copyright notices are extracted by a static text heuristic (may include license-text notices and miss unusual formats), and license expressions remain upstream wording/hints rather than legally reviewed SPDX conclusions.",
            "closure": "Review and normalize every stored copyright text to SPDX License Expressions with human/legal review; keep the verbatim copyright files as attribution; extend selection to cover any external doc symlink targets in wider scopes.",
        },
        {
            "id": "C-GAP-METADATA-01",
            "severity": "low",
            "category": "metadata",
            "observed": {
                "packages_with_control_vs_inventory_field_differences": sum(
                    1 for p in packages if p["control_vs_inventory_field_differences"]
                ),
            },
            "root_cause": "The deb control fields and inventory-normalized fields differ for some packages (for example inventory keeps only the first Description line and normalizes/overrides archive Priority or Section). Both sides are preserved in packages.jsonl.gz; the deb control is authoritative for the package payload while the inventory record is authoritative for graph/archive identity.",
            "closure": "Define and enforce an explicit normalization policy comparing deb control metadata against inventory fields, and record which values are archive overrides versus payload metadata.",
        },
        {
            "id": "C-GAP-AUTH-01",
            "severity": "medium",
            "category": "authenticity",
            "observed": {
                "compatibility_verifies_inventory_index_and_record_hashes": True,
                "compatibility_reruns_gpgv_inrelease_verification": False,
            },
            "root_cause": "The compatibility pipeline hash-pins inventory/sources.lock.json, inventory/dist/inventory.jsonl.gz and every selected record, and verifies each .deb SHA-256/byte size against its selected signed-index record. It relies on the inventory lane's gpgv/InRelease/Release verification rather than re-running that signature verification itself.",
            "closure": "Run the inventory signature verification chain before compatibility fetch/build in CI or add an optional verified-inventory call in fetch_debs.py; keep exact record/deb hash ties.",
        },
        {
            "id": "C-GAP-TOOLING-01",
            "severity": "low",
            "category": "reproducibility",
            "observed": {"parser_host": "python3 stdlib", "package_code_executed": False},
            "root_cause": "Extraction is static and deterministic on Python 3.14 stdlib; behavior and syscall/GLIBC compatibility under a real BloodOS kernel remain untested.",
            "closure": "Pin the pipeline interpreter in CI and add VM-level behavior results tied to the same artifact hashes.",
        },
    ]
    coverage = {
        "schema": SCHEMA,
        "type": "compatibility_coverage",
        "target": inputs["info"]["target"],
        "coverage_unit": "hash-verified selected Ubuntu .deb payload public interfaces",
        "package_code_executed": False,
        "metrics": {
            "packages": len(packages),
            "categories": {k: category_counts[k] for k in sorted(category_counts)},
            "files": len(files),
            "elf_objects": len(elf_records),
            "symbols": symbol_counts,
            "headers": len(headers),
            "services": len(services),
            "service_exec_references": {
                "total": service_exec_references["total"],
                "resolved_in_slice": service_exec_references["resolved_in_slice"],
                "unresolved_in_slice": service_exec_references["unresolved_in_slice"],
            },
            "licenses": summary["counts"]["licenses"],
            "behavior_criteria": criteria_stats,
            "behavioral_tests_executed": False,
            "abi_verdicts_computed": False,
            "transitive_dependency_closure": False,
        },
        "gaps": gap_list,
    }
    outputs["coverage.json"] = write_json(out_dir / "coverage.json", coverage)

    build_lock = {
        "schema": SCHEMA,
        "type": "compatibility_build_lock",
        "target": inputs["info"]["target"],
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
        print(f"compatibility build failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"built compatibility interface inventory in {args.out_dir}: "
        f"{lock['outputs']['summary.json']['bytes']} byte summary, "
        f"{len(lock['outputs'])} outputs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
