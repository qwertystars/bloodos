#!/usr/bin/env python3
"""Build deterministic machine-readable BloodOS Ubuntu inventory and dependency graph.

Reads only verified primary files under inventory/primary (archive metadata is
cryptographically authenticated and all files are checked against inventory/sources.lock.json;
unsigned manifest/list side files are lock-frozen only) and writes compressed JSONL
datasets plus summary/coverage JSON to an output directory (default inventory/dist).
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import lzma
import re
import sys
from pathlib import Path

INVENTORY = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_primary  # noqa: E402

LOCK_PATH = INVENTORY / "sources.lock.json"
SCHEMA = 1
SUITES = fetch_primary.SUITES
COMPONENTS = fetch_primary.COMPONENTS
RELATION_KINDS = [
    "Depends", "Pre-Depends", "Recommends", "Suggests", "Enhances",
    "Conflicts", "Breaks", "Replaces",
]
POSITIVE_RELATIONS = {"depends", "pre-depends", "recommends", "suggests", "enhances"}
HARD_RELATIONS = {"depends", "pre-depends"}
NEGATIVE_RELATIONS = {"conflicts", "breaks", "replaces"}
HARD_ARCHES = {"amd64", "all"}

TERM_RE = re.compile(
    r"^(?P<name>[a-z0-9][a-z0-9+.-]*)"
    r"(?::(?P<archqual>[A-Za-z0-9_-]+))?"
    r"(?:\s*\(\s*(?P<op><<|<=|>=|>>|=|<|>)\s*(?P<ver>[^)\s]+)\s*\))?"
    r"(?:\s*\[\s*(?P<archrest>[^\]]+)\s*\])?"
    r"(?:\s*<\s*(?P<profile>[^>]+)\s*>)?$"
)
SOURCE_REF_RE = re.compile(r"^(?P<name>\S+?)(?:\s+\((?P<version>[^)]+)\))?$")


# ---------------------------------------------------------------------------
# Debian control, version and dependency handling
# ---------------------------------------------------------------------------

def parse_control_paragraph(lines: list[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in lines:
        if line[:1] in (" ", "\t"):
            if key is None:
                raise ValueError(f"continuation without field: {line!r}")
            fields[key] += "\n" + line[1:]
        else:
            key, sep, value = line.partition(":")
            if not sep:
                raise ValueError(f"malformed control line: {line!r}")
            fields[key] = value.strip()
    return fields


def iter_control(path: Path):
    with lzma.open(path, "rt", encoding="utf-8", errors="strict") as f:
        lines: list[str] = []
        for raw in f:
            line = raw.rstrip("\r\n")
            if line == "":
                if lines:
                    yield parse_control_paragraph(lines)
                    lines = []
            else:
                lines.append(line)
        if lines:
            yield parse_control_paragraph(lines)


def _order(ch: str) -> int:
    if ch == "":
        return 0
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _verrevcmp(a: str, b: str) -> int:
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        while (ia < len(a) and not a[ia].isdigit()) or (ib < len(b) and not b[ib].isdigit()):
            ac = _order(a[ia] if ia < len(a) else "")
            bc = _order(b[ib] if ib < len(b) else "")
            if ac != bc:
                return -1 if ac < bc else 1
            ia += 1
            ib += 1
        while ia < len(a) and a[ia] == "0":
            ia += 1
        while ib < len(b) and b[ib] == "0":
            ib += 1
        first = 0
        while ia < len(a) and ib < len(b) and a[ia].isdigit() and b[ib].isdigit():
            if first == 0 and a[ia] != b[ib]:
                first = -1 if a[ia] < b[ib] else 1
            ia += 1
            ib += 1
        if ia < len(a) and a[ia].isdigit():
            return 1
        if ib < len(b) and b[ib].isdigit():
            return -1
        if first:
            return first
    return 0


def split_debian_version(version: str) -> tuple[int, str, str]:
    epoch = 0
    rest = version
    if ":" in rest:
        e, rest = rest.split(":", 1)
        epoch = int(e)
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, ""
    return epoch, upstream, revision


def debian_version_compare(a: str, b: str) -> int:
    ea, ua, ra = split_debian_version(a)
    eb, ub, rb = split_debian_version(b)
    if ea != eb:
        return -1 if ea < eb else 1
    up = _verrevcmp(ua, ub)
    if up:
        return up
    return _verrevcmp(ra, rb)


def normalize_op(op: str | None) -> str | None:
    if not op:
        return None
    return {"<": "<=", ">": ">="}.get(op, op)


def constraint_matches(version: str | None, op: str | None, wanted: str | None) -> bool:
    if not op or not wanted:
        return True
    if version is None:
        # An unversioned Provides does not satisfy a versioned dependency.
        return False
    cmp = debian_version_compare(version, wanted)
    op = normalize_op(op)
    if op in ("<<",):
        return cmp < 0
    if op in ("<=",):
        return cmp <= 0
    if op in ("=",):
        return cmp == 0
    if op in (">=",):
        return cmp >= 0
    if op in (">>",):
        return cmp > 0
    raise ValueError(f"unknown version operator {op!r}")


def parse_term(term: str) -> dict:
    text = re.sub(r"\s+", " ", term.strip())
    m = TERM_RE.match(text)
    if not m:
        return {"raw": term.strip(), "parse_error": True}
    return {
        "raw": term.strip(),
        "name": m.group("name"),
        "arch_qualifier": m.group("archqual"),
        "constraint_op": normalize_op(m.group("op")),
        "constraint_raw_op": m.group("op"),
        "constraint_version": m.group("ver"),
        "architecture_restriction": m.group("archrest"),
        "profile_restriction": m.group("profile"),
        "parse_error": False,
    }


def parse_relation_clauses(raw: str) -> list[str]:
    text = re.sub(r"\s+", " ", raw.strip())
    if not text:
        return []
    return [c.strip() for c in text.split(",") if c.strip()]


def parse_relation_field(raw: str) -> list[dict]:
    clauses = []
    for ci, clause_raw in enumerate(parse_relation_clauses(raw)):
        alts = []
        for ai, alt_raw in enumerate(clause_raw.split("|")):
            alts.append({"index": ai, **parse_term(alt_raw)})
        clauses.append({"clause_index": ci, "raw": clause_raw, "alternatives": alts})
    return clauses


def parse_provides(raw: str) -> list[dict]:
    out = []
    for term in parse_relation_clauses(raw):
        parsed = parse_term(term)
        if parsed.get("parse_error") or parsed.get("constraint_op") not in (None, "="):
            out.append({"raw": term.strip(), "name": parsed.get("name"), "version": parsed.get("constraint_version"),
                        "parse_error": bool(parsed.get("parse_error"))})
            continue
        out.append({
            "raw": term.strip(),
            "name": parsed["name"],
            "version": parsed.get("constraint_version"),
            "arch_qualifier": parsed.get("arch_qualifier"),
        })
    return out


def arch_restriction_matches(restriction: str | None, arch: str = "amd64") -> bool:
    if not restriction:
        return True

    def token_matches(token: str) -> bool:
        if token in {"any", "linux-any", arch, f"linux-{arch}", f"any-{arch}"}:
            return True
        return False

    tokens = restriction.split()
    negatives = [t[1:] for t in tokens if t.startswith("!")]
    positives = [t for t in tokens if not t.startswith("!")]
    if any(token_matches(t) for t in negatives):
        return False
    if positives and not any(token_matches(t) for t in positives):
        return False
    return True


# ---------------------------------------------------------------------------
# Input model
# ---------------------------------------------------------------------------

def parse_source_ref(raw: str | None, package: str, version: str) -> dict:
    if not raw:
        return {"name": package, "version": version, "explicit": False}
    m = SOURCE_REF_RE.match(raw.strip())
    if not m:
        raise ValueError(f"bad Source field {raw!r}")
    return {
        "name": m.group("name"),
        "version": m.group("version") or version,
        "explicit": m.group("version") is not None,
    }


def bool_field(value: str | None) -> bool:
    return value is not None and value.strip().lower() in {"yes", "true", "1"}


def parse_size_int(value: str | None) -> int | None:
    if value is None or not value.strip():
        return None
    try:
        return int(value.strip())
    except ValueError:
        return None


def source_files_from_fields(fields: dict[str, str]) -> list[dict]:
    sha256: dict[str, dict] = {}
    if "Checksums-Sha256" in fields:
        for line in fields["Checksums-Sha256"].splitlines():
            parts = line.split()
            if len(parts) >= 3:
                sha256[parts[-1]] = {"sha256": parts[0], "bytes": int(parts[1])}
    files = []
    if "Files" in fields:
        for line in fields["Files"].splitlines():
            parts = line.split()
            if len(parts) >= 3:
                name = parts[-1]
                entry = {"name": name, "bytes": int(parts[1]), "md5": parts[0]}
                entry.update(sha256.get(name, {}))
                files.append(entry)
    return files


def load_binary_packages(lock: dict) -> tuple[dict[str, dict], dict]:
    nodes: dict[str, dict] = {}
    stats = {"entries_total": 0, "duplicates_merged": 0, "duplicate_field_conflicts": []}
    for suite in lock["suites"]:
        for component in lock["components"]:
            rel = f"primary/archive/{suite}/{component}/binary-amd64/Packages.xz"
            path = INVENTORY / rel
            for fields in iter_control(path):
                stats["entries_total"] += 1
                package = fields["Package"]
                version = fields["Version"]
                arch = fields["Architecture"]
                node_id = f"{package}|{version}|{arch}"
                origin = {
                    "suite": suite,
                    "component": component,
                    "section": fields.get("Section"),
                    "filename": fields.get("Filename"),
                    "sha256": fields.get("SHA256"),
                }
                provides = parse_provides(fields.get("Provides", ""))
                record = {
                    "schema": SCHEMA,
                    "type": "binary_package_version",
                    "id": node_id,
                    "package": package,
                    "version": version,
                    "architecture": arch,
                    "source": parse_source_ref(fields.get("Source"), package, version),
                    "origins": [origin],
                    "section": fields.get("Section"),
                    "priority": fields.get("Priority"),
                    "essential": bool_field(fields.get("Essential")),
                    "protected": bool_field(fields.get("Protected")),
                    "installed_size_kib": parse_size_int(fields.get("Installed-Size")),
                    "maintainer": fields.get("Maintainer"),
                    "homepage": fields.get("Homepage"),
                    "multi_arch": fields.get("Multi-Arch"),
                    "description": fields.get("Description"),
                    "filename": fields.get("Filename"),
                    "size_bytes": parse_size_int(fields.get("Size")),
                    "sha256": fields.get("SHA256"),
                    "provides": provides,
                    "fields": dict(fields),
                }
                old = nodes.get(node_id)
                if old is None:
                    nodes[node_id] = record
                else:
                    stats["duplicates_merged"] += 1
                    if origin not in old["origins"]:
                        old["origins"].append(origin)
                    if old["fields"] != fields:
                        differing = sorted(set(old["fields"]) ^ set(fields) | {
                            k for k in set(old["fields"]) & set(fields) if old["fields"][k] != fields[k]
                        })
                        old.setdefault("origin_field_overrides", []).append({
                            "suite": suite,
                            "component": component,
                            "fields": {k: fields.get(k) for k in differing},
                        })
                        stats["duplicate_field_conflicts"].append({
                            "id": node_id,
                            "existing_origins": [{"suite": o["suite"], "component": o["component"]} for o in old["origins"]],
                            "new_origin": {"suite": suite, "component": component},
                            "differing_keys": differing,
                        })
    for n in nodes.values():
        n["origins"].sort(key=lambda o: (o["suite"], o["component"]))
        if "origin_field_overrides" in n:
            n["origin_field_overrides"].sort(key=lambda o: (o["suite"], o["component"]))
    return nodes, stats


def load_source_packages(lock: dict) -> tuple[dict[str, dict], dict]:
    nodes: dict[str, dict] = {}
    stats = {"entries_total": 0, "duplicates_merged": 0, "duplicate_field_conflicts": []}
    for suite in lock["suites"]:
        for component in lock["components"]:
            rel = f"primary/archive/{suite}/{component}/source/Sources.xz"
            path = INVENTORY / rel
            for fields in iter_control(path):
                stats["entries_total"] += 1
                package = fields["Package"]
                version = fields["Version"]
                node_id = f"{package}|{version}"
                origin = {
                    "suite": suite,
                    "component": component,
                    "section": fields.get("Section"),
                    "directory": fields.get("Directory"),
                }
                binaries = [b.strip() for b in fields.get("Binary", "").split(",") if b.strip()]
                record = {
                    "schema": SCHEMA,
                    "type": "source_package_version",
                    "id": node_id,
                    "package": package,
                    "version": version,
                    "origins": [origin],
                    "section": fields.get("Section"),
                    "priority": fields.get("Priority"),
                    "maintainer": fields.get("Maintainer"),
                    "homepage": fields.get("Homepage"),
                    "format": fields.get("Format"),
                    "standards_version": fields.get("Standards-Version"),
                    "directory": fields.get("Directory"),
                    "binaries": binaries,
                    "source_files": source_files_from_fields(fields),
                    "fields": dict(fields),
                }
                old = nodes.get(node_id)
                if old is None:
                    nodes[node_id] = record
                else:
                    stats["duplicates_merged"] += 1
                    if origin not in old["origins"]:
                        old["origins"].append(origin)
                    if old["fields"] != fields:
                        differing = sorted(set(old["fields"]) ^ set(fields) | {
                            k for k in set(old["fields"]) & set(fields) if old["fields"][k] != fields[k]
                        })
                        old.setdefault("origin_field_overrides", []).append({
                            "suite": suite,
                            "component": component,
                            "fields": {k: fields.get(k) for k in differing},
                        })
                        stats["duplicate_field_conflicts"].append({
                            "id": node_id,
                            "existing_origins": [{"suite": o["suite"], "component": o["component"]} for o in old["origins"]],
                            "new_origin": {"suite": suite, "component": component},
                            "differing_keys": differing,
                        })
    for n in nodes.values():
        n["origins"].sort(key=lambda o: (o["suite"], o["component"]))
        n["binaries"].sort()
        if "origin_field_overrides" in n:
            n["origin_field_overrides"].sort(key=lambda o: (o["suite"], o["component"]))
    return nodes, stats


# ---------------------------------------------------------------------------
# Dependency graph
# ---------------------------------------------------------------------------

def build_graph(binary_nodes: dict[str, dict], source_nodes: dict[str, dict]) -> dict:
    by_name: dict[str, list[dict]] = collections.defaultdict(list)
    providers: dict[str, list[tuple[dict, dict]]] = collections.defaultdict(list)
    for rec in binary_nodes.values():
        by_name[rec["package"]].append(rec)
        for prov in rec["provides"]:
            if prov.get("parse_error") or not prov.get("name"):
                continue
            providers[prov["name"]].append((rec, prov))

    def group_for(kind: str) -> str:
        if kind in HARD_RELATIONS:
            return "hard_dependency"
        if kind in POSITIVE_RELATIONS:
            return "optional_dependency"
        return "conflict_or_replacement"

    # Map binary packages to source package versions.
    source_versions_by_name: dict[str, list[str]] = collections.defaultdict(list)
    for src_rec in source_nodes.values():
        source_versions_by_name[src_rec["package"]].append(src_rec["version"])
    source_unmatched = 0
    source_unmatched_name_present = 0
    for rec in binary_nodes.values():
        src = rec["source"]
        src_id = f"{src['name']}|{src['version']}"
        if src_id in source_nodes:
            src["id"] = src_id
        else:
            src["id"] = None
            source_unmatched += 1
            versions = sorted(source_versions_by_name.get(src["name"], []))
            if versions:
                source_unmatched_name_present += 1
                src["archive_versions"] = versions

    edges_all: list[tuple] = []
    declared_relations: list[dict] = []
    relation_matches: list[dict] = []
    unresolved: list[dict] = []
    inactive: list[dict] = []
    parse_errors: list[dict] = []
    kind_stats = collections.defaultdict(lambda: {
        "clauses": 0, "alternatives": 0, "active_clauses": 0,
        "matched": 0, "active_unmatched": 0, "inactive_out_of_scope": 0,
        "ignored_self_target_only": 0, "edges": 0, "edges_via_provides": 0,
        "ignored_self_candidates": 0, "ignored_self_candidates_direct": 0,
        "ignored_self_candidates_via_provides": 0,
    })
    qualifier_counts = collections.Counter()
    arch_restriction_counts = collections.Counter()
    profile_restriction_counts = collections.Counter()
    reason_counts = collections.Counter()
    self_target_by_kind = collections.Counter()
    self_only_by_kind = collections.Counter()
    inactive_by_kind = collections.Counter()

    for rec in sorted(binary_nodes.values(), key=lambda r: r["id"]):
        from_id = rec["id"]
        for rel_kind in RELATION_KINDS:
            raw = rec["fields"].get(rel_kind)
            if raw is None:
                continue
            kind = rel_kind.lower()
            group = group_for(kind)
            clauses = parse_relation_field(raw)
            for clause in clauses:
                ks = kind_stats[kind]
                ks["clauses"] += 1
                raw_alts = []
                match_alts = []
                clause_actionable_count = 0
                clause_ignored_self_count = 0
                active_alts = 0
                for alt in clause["alternatives"]:
                    ks["alternatives"] += 1
                    qualifier_counts[alt.get("arch_qualifier") or "(none)"] += 1
                    if alt.get("architecture_restriction"):
                        arch_restriction_counts[alt["architecture_restriction"]] += 1
                    if alt.get("profile_restriction"):
                        profile_restriction_counts[alt["profile_restriction"]] += 1
                    raw_alts.append({
                        "index": alt["index"],
                        "name": alt.get("name"),
                        "raw": alt["raw"],
                        "parse_error": bool(alt.get("parse_error")),
                        "arch_qualifier": alt.get("arch_qualifier"),
                        "constraint_op": alt.get("constraint_op"),
                        "constraint_raw_op": alt.get("constraint_raw_op"),
                        "constraint_version": alt.get("constraint_version"),
                        "architecture_restriction": alt.get("architecture_restriction"),
                        "profile_restriction": alt.get("profile_restriction"),
                    })
                    candidates: list[tuple[str, str | None]] = []
                    ignored_self: list[tuple[str, str | None]] = []
                    if alt.get("parse_error"):
                        parse_errors.append({
                            "from": from_id, "kind": kind, "clause_index": clause["clause_index"],
                            "alternative_index": alt["index"], "raw": alt["raw"],
                        })
                        reason = "parse_error"
                        active = False
                    elif not arch_restriction_matches(alt.get("architecture_restriction")):
                        reason = "architecture_restriction_excludes_amd64"
                        active = False
                    elif alt.get("arch_qualifier") not in (None, "any", "native", "amd64"):
                        reason = "foreign_architecture_qualifier_out_of_scope"
                        active = False
                    else:
                        reason = None
                        active = True
                        active_alts += 1
                        seen_targets: set[str] = set()
                        direct_targets = sorted(by_name.get(alt["name"], []), key=lambda r: r["id"])
                        for target in direct_targets:
                            if target["architecture"] not in HARD_ARCHES:
                                continue
                            if not constraint_matches(target["version"], alt.get("constraint_op"), alt.get("constraint_version")):
                                continue
                            if kind in NEGATIVE_RELATIONS and target["id"] == from_id:
                                if target["id"] not in seen_targets:
                                    ignored_self.append((target["id"], None))
                                    seen_targets.add(target["id"])
                            else:
                                candidates.append((target["id"], None))
                                seen_targets.add(target["id"])
                        provided_targets = sorted(
                            providers.get(alt["name"], []),
                            key=lambda x: (x[0]["id"], x[1].get("version") or "", x[1].get("raw") or ""),
                        )
                        for provider_rec, prov in provided_targets:
                            if provider_rec["id"] in seen_targets:
                                continue
                            if not constraint_matches(prov.get("version"), alt.get("constraint_op"), alt.get("constraint_version")):
                                continue
                            if kind in NEGATIVE_RELATIONS and provider_rec["id"] == from_id:
                                ignored_self.append((provider_rec["id"], alt["name"]))
                                seen_targets.add(provider_rec["id"])
                            else:
                                candidates.append((provider_rec["id"], alt["name"]))
                                seen_targets.add(provider_rec["id"])
                        candidates.sort(key=lambda c: (c[0], c[1] or ""))
                        ignored_self.sort(key=lambda c: (c[0], c[1] or ""))
                        if not candidates:
                            if ignored_self:
                                reason = "ignored_self_target_only"
                            elif alt["name"] in by_name or alt["name"] in providers:
                                reason = "version_constraint_unmatched_or_arch_unsupported"
                            else:
                                reason = "target_package_or_virtual_absent"
                    if not candidates and reason:
                        reason_counts[reason] += 1

                    candidate_ids = [target_id for target_id, _ in candidates]
                    ignored_self_candidates = [
                        {"id": target_id, "via_provides": via} for target_id, via in ignored_self
                    ]
                    for target_id, via in candidates:
                        edges_all.append((
                            from_id, kind, clause["clause_index"], alt["index"], target_id, alt["name"],
                            alt.get("constraint_op"), alt.get("constraint_version"), via,
                        ))
                        ks["edges"] += 1
                        if via is not None:
                            ks["edges_via_provides"] += 1
                    for target_id, via in ignored_self:
                        ks["ignored_self_candidates"] += 1
                        if via is None:
                            ks["ignored_self_candidates_direct"] += 1
                        else:
                            ks["ignored_self_candidates_via_provides"] += 1
                    clause_actionable_count += len(candidates)
                    clause_ignored_self_count += len(ignored_self)
                    match_alts.append({
                        "index": alt["index"],
                        "name": alt.get("name"),
                        "active": active,
                        "inactive_reason": None if active else reason,
                        "actionable_candidate_count": len(candidates),
                        "actionable_candidate_ids": candidate_ids,
                        "ignored_self_candidate_count": len(ignored_self),
                        "ignored_self_candidates": ignored_self_candidates,
                        "no_match_reason": reason if not candidates else None,
                    })

                if active_alts > 0:
                    ks["active_clauses"] += 1
                if clause_actionable_count > 0:
                    status = "matched"
                    ks["matched"] += 1
                elif active_alts == 0:
                    status = "inactive_out_of_scope"
                    ks["inactive_out_of_scope"] += 1
                    inactive_by_kind[kind] += 1
                elif clause_ignored_self_count > 0:
                    status = "ignored_self_target_only"
                    ks["ignored_self_target_only"] += 1
                    self_only_by_kind[kind] += 1
                else:
                    status = "active_unmatched"
                    ks["active_unmatched"] += 1
                if clause_ignored_self_count > 0:
                    self_target_by_kind[kind] += 1

                declared_relations.append({
                    "schema": SCHEMA,
                    "type": "declared_relation_clause",
                    "from": from_id,
                    "kind": kind,
                    "group": group,
                    "clause_index": clause["clause_index"],
                    "raw": clause["raw"],
                    "alternatives": raw_alts,
                })
                match_record = {
                    "schema": SCHEMA,
                    "type": "relation_match",
                    "from": from_id,
                    "kind": kind,
                    "group": group,
                    "clause_index": clause["clause_index"],
                    "raw": clause["raw"],
                    "status": status,
                    "active_alternatives": active_alts,
                    "inactive_alternatives": len(clause["alternatives"]) - active_alts,
                    "actionable_candidate_count": clause_actionable_count,
                    "ignored_self_candidate_count": clause_ignored_self_count,
                    "alternatives": match_alts,
                }
                relation_matches.append(match_record)
                if status == "active_unmatched" and kind in POSITIVE_RELATIONS:
                    unresolved.append(match_record)
                if status == "inactive_out_of_scope":
                    inactive.append(match_record)

    edges_all.sort(key=lambda e: (e[0], e[1], e[2], e[3], e[4], e[5] or "", e[6] or "", e[7] or ""))
    declared_relations.sort(key=lambda r: (r["from"], r["kind"], r["clause_index"]))
    relation_matches.sort(key=lambda r: (r["from"], r["kind"], r["clause_index"]))
    unresolved.sort(key=lambda r: (r["from"], r["kind"], r["clause_index"]))
    inactive.sort(key=lambda r: (r["from"], r["kind"], r["clause_index"]))
    parse_errors.sort(key=lambda e: (e["from"], e["kind"], e["clause_index"], e["alternative_index"]))

    provider_edges_by_kind = collections.Counter()
    for e in edges_all:
        if e[8] is not None:
            provider_edges_by_kind[e[1]] += 1
    group_stats = {}
    for group in ("hard_dependency", "optional_dependency", "conflict_or_replacement"):
        kinds = [k for k in kind_stats if group_for(k) == group]
        group_stats[group] = {
            "clauses": sum(kind_stats[k]["clauses"] for k in kinds),
            "alternatives": sum(kind_stats[k]["alternatives"] for k in kinds),
            "active_clauses": sum(kind_stats[k]["active_clauses"] for k in kinds),
            "matched": sum(kind_stats[k]["matched"] for k in kinds),
            "active_unmatched": sum(kind_stats[k]["active_unmatched"] for k in kinds),
            "inactive_out_of_scope": sum(kind_stats[k]["inactive_out_of_scope"] for k in kinds),
            "ignored_self_target_only": sum(kind_stats[k]["ignored_self_target_only"] for k in kinds),
            "edges": sum(kind_stats[k]["edges"] for k in kinds),
            "edges_via_provides": sum(kind_stats[k]["edges_via_provides"] for k in kinds),
        }

    unresolved_counts = collections.Counter()
    unresolved_packages = collections.Counter()
    for r in unresolved:
        kind = r["kind"]
        for alt in r["alternatives"]:
            if alt["actionable_candidate_count"] == 0:
                unresolved_counts[(kind, alt["name"])] += 1
        unresolved_packages[kind] += 1

    ignored_self_total = sum(self_target_by_kind.values())
    ignored_self_only_total = sum(self_only_by_kind.values())
    ignored_self_candidates_total = sum(kind_stats[k]["ignored_self_candidates"] for k in kind_stats)
    ignored_self_direct_total = sum(kind_stats[k]["ignored_self_candidates_direct"] for k in kind_stats)
    ignored_self_via_total = sum(kind_stats[k]["ignored_self_candidates_via_provides"] for k in kind_stats)

    return {
        "edges_all": edges_all,
        "declared_relations": declared_relations,
        "relation_matches": relation_matches,
        "unresolved": unresolved,
        "inactive": inactive,
        "parse_errors": parse_errors,
        "kind_stats": dict(kind_stats),
        "group_stats": group_stats,
        "qualifier_counts": dict(qualifier_counts.most_common()),
        "arch_restriction_counts": dict(arch_restriction_counts.most_common()),
        "profile_restriction_counts": dict(profile_restriction_counts.most_common()),
        "provider_edges_by_kind": dict(provider_edges_by_kind.most_common()),
        "no_match_reasons": dict(reason_counts.most_common()),
        "inactive_by_kind": dict(inactive_by_kind.most_common()),
        "self_target": {
            "raw_clauses": ignored_self_total,
            "ignored_self_only_clauses": ignored_self_only_total,
            "ignored_self_candidates": ignored_self_candidates_total,
            "ignored_self_candidates_direct": ignored_self_direct_total,
            "ignored_self_candidates_via_provides": ignored_self_via_total,
            "by_kind": {
                kind: {
                    "raw_clauses": self_target_by_kind[kind],
                    "ignored_self_only_clauses": self_only_by_kind[kind],
                    "ignored_self_candidates": kind_stats[kind]["ignored_self_candidates"],
                    "ignored_self_candidates_direct": kind_stats[kind]["ignored_self_candidates_direct"],
                    "ignored_self_candidates_via_provides": kind_stats[kind]["ignored_self_candidates_via_provides"],
                }
                for kind in sorted(kind_stats)
            },
        },
        "source_unmatched_binaries": source_unmatched,
        "source_unmatched_name_present": source_unmatched_name_present,
        "unresolved_targets_by_kind": {
            kind: [{"name": name, "clauses": count} for (k, name), count in unresolved_counts.most_common() if k == kind][:40]
            for kind in sorted({k for k, _ in unresolved_counts})
        },
        "unresolved_clause_counts": dict(unresolved_packages),
    }

# ---------------------------------------------------------------------------
# Edition manifests and ISO file lists
# ---------------------------------------------------------------------------

EDITION_FILES = {
    "desktop": "ubuntu-26.04.1-desktop-amd64.manifest",
    "live-server": "ubuntu-26.04.1-live-server-amd64.manifest",
    "wsl": "ubuntu-26.04.1-wsl-amd64.manifest",
}
EDITION_LISTS = {
    "desktop": "ubuntu-26.04.1-desktop-amd64.list",
    "live-server": "ubuntu-26.04.1-live-server-amd64.list",
}


def load_editions(binary_nodes: dict[str, dict]) -> tuple[list[dict], list[dict], dict]:
    by_name: dict[str, list[dict]] = collections.defaultdict(list)
    for rec in binary_nodes.values():
        by_name[rec["package"]].append(rec)
    manifest_records = []
    edition_stats = {}
    for edition, name in EDITION_FILES.items():
        path = INVENTORY / "primary/cdimage" / name
        rows = []
        packages = set()
        for line in path.read_text().splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                raise ValueError(f"bad manifest line in {name}: {line!r}")
            raw_pkg = parts[0]
            if raw_pkg.startswith("snap:"):
                if len(parts) < 3:
                    raise ValueError(f"snap manifest row missing channel/revision in {name}: {line!r}")
                entry_type = "snap"
                snap_name = raw_pkg[len("snap:"):]
                package = None
                manifest_arch_qualifier = None
                version = None
                channel = parts[1]
                revision = parts[2]
                manifest_column_count = len(parts)
                matches = []
                exact = []
                archive_versions = []
                status = "snap_outside_deb_archive_scope"
            else:
                if len(parts) < 2:
                    raise ValueError(f"deb manifest row missing version in {name}: {line!r}")
                entry_type = "deb"
                snap_name = None
                manifest_arch_qualifier = raw_pkg.rsplit(":", 1)[1] if ":" in raw_pkg else None
                package = raw_pkg.rsplit(":", 1)[0] if ":" in raw_pkg else raw_pkg
                version = parts[1]
                channel = None
                revision = None
                manifest_column_count = len(parts)
                packages.add(package)
                matches = by_name.get(package, [])
                exact = sorted({m["id"] for m in matches if m["version"] == version})
                archive_versions = sorted({m["version"] for m in matches})
                if exact:
                    status = "exact_version_in_archive"
                elif matches:
                    status = "name_present_version_differs"
                else:
                    status = "package_absent_from_archive_scope"
            rec = {
                "schema": SCHEMA,
                "type": "edition_manifest_entry",
                "edition": edition,
                "manifest_file": name,
                "entry_type": entry_type,
                "package": package,
                "snap_name": snap_name,
                "manifest_package_token": raw_pkg,
                "manifest_arch_qualifier": manifest_arch_qualifier,
                "manifest_column_count": manifest_column_count,
                "version": version,
                "channel": channel,
                "revision": revision,
                "match_status": status,
                "inventory_ids": exact,
                "archive_versions": archive_versions,
            }
            manifest_records.append(rec)
            rows.append(rec)
        deb_rows = [r for r in rows if r["entry_type"] == "deb"]
        snap_rows = [r for r in rows if r["entry_type"] == "snap"]
        edition_stats[edition] = {
            "manifest_file": name,
            "manifest_sha256": fetch_primary.sha256_file(path),
            "manifest_entries": len(rows),
            "deb_package_entries": len(deb_rows),
            "unique_deb_package_names": len(packages),
            "snap_entries": len(snap_rows),
            "snaps": [
                {"name": r["snap_name"], "channel": r["channel"], "revision": r["revision"]}
                for r in sorted(snap_rows, key=lambda x: x["snap_name"] or "")
            ],
            "manifest_tokens_with_arch_qualifier": sum(r["manifest_arch_qualifier"] is not None for r in deb_rows),
            "exact_version_matches": sum(r["match_status"] == "exact_version_in_archive" for r in deb_rows),
            "version_differs": sum(r["match_status"] == "name_present_version_differs" for r in deb_rows),
            "package_absent": sum(r["match_status"] == "package_absent_from_archive_scope" for r in deb_rows),
        }
    manifest_records.sort(key=lambda r: (
        r["edition"], r["entry_type"], r["package"] or r["snap_name"] or "",
        r.get("version") or r.get("channel") or "", r.get("revision") or "",
    ))

    file_records = []
    for edition, name in EDITION_LISTS.items():
        path = INVENTORY / "primary/cdimage" / name
        paths = set()
        for line in path.read_text().splitlines():
            p = line.strip()
            if p:
                paths.add(p)
        for p in sorted(paths):
            file_records.append({
                "schema": SCHEMA,
                "type": "edition_iso_file_path",
                "edition": edition,
                "list_file": name,
                "path": p,
            })
        top_levels = collections.Counter()
        for p in paths:
            segment = p.strip("/").split("/", 1)[0] if p.strip("/") else "(root)"
            top_levels[segment] += 1
        edition_stats[edition].update({
            "list_file": name,
            "list_sha256": fetch_primary.sha256_file(path),
            "list_path_count": len(paths),
            "list_top_level_paths": dict(top_levels.most_common()),
            "list_note": "ISO image root file list, not an installed-system package file inventory.",
        })
    file_records.sort(key=lambda r: (r["edition"], r["path"]))
    return manifest_records, file_records, edition_stats


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def gzip_bytes(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def write_jsonl_gz(path: Path, records: list[dict]) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = b"".join(
        (json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        for r in records
    )
    data = gzip_bytes(payload)
    path.write_bytes(data)
    return {"path": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "records": len(records)}


def write_json(path: Path, obj: dict) -> dict:
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_text(data.decode("utf-8"))
    return {"path": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


# ---------------------------------------------------------------------------
# Main build
# ---------------------------------------------------------------------------

def build(out_dir: Path, verify: bool = True) -> dict:
    lock = fetch_primary.load_lock_file(LOCK_PATH)
    fetch_primary.validate_baseline_scope(lock)
    lock_sha = fetch_primary.sha256_file(LOCK_PATH)
    if verify:
        fetch_primary.verify_release_chain(lock, verify_files=True)

    binary_nodes, binary_stats = load_binary_packages(lock)
    source_nodes, source_stats = load_source_packages(lock)
    graph = build_graph(binary_nodes, source_nodes)
    manifest_records, file_records, edition_stats = load_editions(binary_nodes)

    out_dir.mkdir(parents=True, exist_ok=True)
    inventory_path = out_dir / "inventory.jsonl.gz"
    sources_path = out_dir / "source_inventory.jsonl.gz"
    relations_path = out_dir / "relations.jsonl.gz"
    relation_matches_path = out_dir / "relation_matches.jsonl.gz"
    unresolved_path = out_dir / "unresolved_relations.jsonl.gz"
    inactive_path = out_dir / "inactive_relations.jsonl.gz"
    relation_edges_path = out_dir / "relation_edges.jsonl.gz"
    dependency_edges_path = out_dir / "dependency_edges.jsonl.gz"
    parse_errors_path = out_dir / "parse_errors.jsonl.gz"
    manifests_path = out_dir / "edition_manifests.jsonl.gz"
    lists_path = out_dir / "edition_file_lists.jsonl.gz"
    summary_path = out_dir / "summary.json"
    coverage_path = out_dir / "coverage.json"
    lockout_path = out_dir / "build.lock.json"

    def edge_records(edges: list[tuple], type_name: str) -> list[dict]:
        return [
            {
                "schema": SCHEMA,
                "type": type_name,
                "from": e[0],
                "kind": e[1],
                "group": (
                    "hard_dependency" if e[1] in HARD_RELATIONS
                    else "optional_dependency" if e[1] in POSITIVE_RELATIONS
                    else "conflict_or_replacement"
                ),
                "clause_index": e[2],
                "alternative_index": e[3],
                "to": e[4],
                "target_package": e[5],
                "constraint_op": e[6],
                "constraint_version": e[7],
                "via_provides": e[8],
            }
            for e in edges
        ]

    relation_edges = graph["edges_all"]
    dependency_edges = [e for e in relation_edges if e[1] in POSITIVE_RELATIONS]
    outputs = {}
    outputs["inventory"] = write_jsonl_gz(inventory_path, sorted(binary_nodes.values(), key=lambda r: r["id"]))
    outputs["source_inventory"] = write_jsonl_gz(sources_path, sorted(source_nodes.values(), key=lambda r: r["id"]))
    outputs["relations"] = write_jsonl_gz(relations_path, graph["declared_relations"])
    outputs["relation_matches"] = write_jsonl_gz(relation_matches_path, graph["relation_matches"])
    outputs["unresolved_relations"] = write_jsonl_gz(unresolved_path, graph["unresolved"])
    outputs["inactive_relations"] = write_jsonl_gz(inactive_path, graph["inactive"])
    outputs["relation_edges"] = write_jsonl_gz(relation_edges_path, edge_records(relation_edges, "relation_edge"))
    outputs["dependency_edges"] = write_jsonl_gz(dependency_edges_path, edge_records(dependency_edges, "dependency_edge"))
    outputs["parse_errors"] = write_jsonl_gz(parse_errors_path, graph["parse_errors"])
    outputs["edition_manifests"] = write_jsonl_gz(manifests_path, manifest_records)
    outputs["edition_file_lists"] = write_jsonl_gz(lists_path, file_records)

    # Coverage metrics that are facts about the input metadata. Field counts
    # are unique package versions, including fields carried in origin overrides.
    binary_total = len(binary_nodes)
    source_total = len(source_nodes)
    field_presence = collections.Counter()
    for rec in binary_nodes.values():
        keys = set(rec["fields"].keys())
        for override in rec.get("origin_field_overrides", []):
            keys.update(override["fields"].keys())
        field_presence.update(keys)
    license_field_present = sum(1 for r in binary_nodes.values() if "License" in r["fields"])
    source_license_field_present = sum(1 for r in source_nodes.values() if "License" in r["fields"])
    interface_fields = [
        "Commands", "Cnf-Extra-Commands", "Cnf-Ignore-Commands", "Cnf-Visible-Pkgname",
        "Modaliases", "Pmaliases", "Build-Ids", "Gstreamer-Elements", "Gstreamer-Decoders",
        "Gstreamer-Encoders", "Gstreamer-Uri-Sinks", "Gstreamer-Uri-Sources", "Python-Egg-Name",
        "Python-Version", "Ruby-Versions", "Lua-Versions", "Go-Import-Path", "Javascript-Built-Using",
        "X-Cargo-Built-Using", "Support", "Task", "Tag", "Description-md5",
    ]
    interface_field_counts = {k: field_presence.get(k, 0) for k in interface_fields}
    total_relations = len(graph["declared_relations"])
    unresolved_total = len(graph["unresolved"])
    inactive_total = len(graph["inactive"])
    inactive_positive = sum(1 for r in graph["inactive"] if r["kind"] in POSITIVE_RELATIONS)
    kind_stats = graph["kind_stats"]
    hard_unmatched = sum(kind_stats.get(k, {}).get("active_unmatched", 0) for k in ("depends", "pre-depends"))
    hard_clauses = sum(kind_stats.get(k, {}).get("clauses", 0) for k in ("depends", "pre-depends"))
    positive_unresolved_by_kind = {
        k: kind_stats[k]["active_unmatched"]
        for k in sorted(kind_stats) if k in POSITIVE_RELATIONS
    }
    relation_edges_total = len(relation_edges)
    dependency_edges_total = len(dependency_edges)
    hard_dependency_edges = sum(kind_stats[k]["edges"] for k in HARD_RELATIONS if k in kind_stats)
    optional_dependency_edges = sum(
        kind_stats[k]["edges"] for k in POSITIVE_RELATIONS - HARD_RELATIONS if k in kind_stats
    )
    conflict_or_replacement_edges = relation_edges_total - dependency_edges_total
    via_provides_by_kind = graph["provider_edges_by_kind"]
    via_provides_all = sum(via_provides_by_kind.values())
    via_provides_positive = sum(v for k, v in via_provides_by_kind.items() if k in POSITIVE_RELATIONS)
    via_provides_conflict = via_provides_all - via_provides_positive
    self_target = graph["self_target"]
    source_unmatched_bins = graph["source_unmatched_binaries"]
    task_memberships = collections.Counter()
    section_counts = collections.Counter()
    priority_counts = collections.Counter()
    arch_counts = collections.Counter()
    origin_counts = collections.Counter()
    pocket_versions: dict[tuple[str, str, str], set[str]] = collections.defaultdict(set)
    for rec in binary_nodes.values():
        section_counts[rec["section"] or "(none)"] += 1
        priority_counts[rec["priority"] or "(none)"] += 1
        arch_counts[rec["architecture"] or "(none)"] += 1
        for o in rec["origins"]:
            origin_counts[f"{o['suite']}/{o['component']}"] += 1
            pocket_versions[(o["suite"], o["component"], rec["package"])].add(rec["version"])
        task_raw = rec["fields"].get("Task", "")
        for task in {t.strip() for t in task_raw.split(",") if t.strip()}:
            task_memberships[task] += 1
    multi_version_pockets = {
        f"{suite}/{component}/{package}": sorted(versions)
        for (suite, component, package), versions in sorted(pocket_versions.items())
        if len(versions) > 1
    }
    hard_unresolved = [r for r in graph["unresolved"] if r["kind"] in HARD_RELATIONS]
    hard_reason_counts = collections.Counter()
    hard_unresolved_packages = collections.Counter()
    for r in hard_unresolved:
        hard_unresolved_packages[r["from"]] += 1
        for alt in r["alternatives"]:
            if alt["actionable_candidate_count"] == 0:
                hard_reason_counts[alt["no_match_reason"]] += 1
    missing_homepage = sum(1 for r in binary_nodes.values() if not r["homepage"])
    missing_sha256 = sum(1 for r in binary_nodes.values() if not r["sha256"])
    no_description = sum(1 for r in binary_nodes.values() if not r["description"])

    # Verify every manifest package name is a package in the signed archive scope.
    manifest_absent = {e: s["package_absent"] for e, s in edition_stats.items()}
    manifest_exact = {e: s["exact_version_matches"] for e, s in edition_stats.items()}
    manifest_differs = {e: s["version_differs"] for e, s in edition_stats.items()}
    list_counts = {e: edition_stats[e]["list_path_count"] for e in EDITION_LISTS}
    keyring_sha256 = next(f["sha256"] for f in lock["files"] if f["kind"] == "keyring")

    summary = {
        "schema": SCHEMA,
        "type": "inventory_summary",
        "target": lock["target"],
        "input_lock": {
            "path": "sources.lock.json",
            "sha256": lock_sha,
            "file_count": len(lock["files"]),
            "bytes": sum(f["bytes"] for f in lock["files"]),
        },
        "counts": {
            "binary_entries_across_suites": binary_stats["entries_total"],
            "binary_package_versions_unique": binary_total,
            "binary_duplicates_merged": binary_stats["duplicates_merged"],
            "binary_duplicate_field_conflicts": len(binary_stats["duplicate_field_conflicts"]),
            "binary_package_names_unique": len({r["package"] for r in binary_nodes.values()}),
            "source_entries_across_suites": source_stats["entries_total"],
            "source_package_versions_unique": source_total,
            "source_duplicates_merged": source_stats["duplicates_merged"],
            "source_duplicate_field_conflicts": len(source_stats["duplicate_field_conflicts"]),
            "source_package_names_unique": len({r["package"] for r in source_nodes.values()}),
            "binary_packages_linked_to_source_version": binary_total - source_unmatched_bins,
            "binary_packages_without_matching_source_version": source_unmatched_bins,
            "binary_packages_with_source_name_present_but_version_absent": graph["source_unmatched_name_present"],
            "pockets_with_multiple_binary_versions": len(multi_version_pockets),
            "relation_clauses": total_relations,
            "actionable_relation_edges_total": relation_edges_total,
            "dependency_edges_positive": dependency_edges_total,
            "hard_dependency_edges": hard_dependency_edges,
            "optional_dependency_edges": optional_dependency_edges,
            "conflict_or_replacement_edges": conflict_or_replacement_edges,
            "active_unmatched_positive_relation_clauses": unresolved_total,
            "inactive_out_of_scope_relation_clauses": inactive_total,
            "inactive_out_of_scope_positive_relation_clauses": inactive_positive,
            "self_target_clauses": self_target["raw_clauses"],
            "self_target_only_matched_clauses": self_target["ignored_self_only_clauses"],
            "self_target_candidates_ignored": self_target["ignored_self_candidates"],
            "parse_errors": len(graph["parse_errors"]),
            "essential_packages": sum(1 for r in binary_nodes.values() if r["essential"]),
            "protected_packages": sum(1 for r in binary_nodes.values() if r["protected"]),
            "supported_architectures_in_scope": sorted(arch_counts),
        },
        "architecture_distribution": dict(arch_counts.most_common()),
        "origin_distribution": dict(sorted(origin_counts.items())),
        "priority_distribution": dict(priority_counts.most_common()),
        "section_top": dict(section_counts.most_common(40)),
        "task_memberships_top": dict(task_memberships.most_common(30)),
        "relation_stats_by_kind": {
            k: {**v, "kind_group": (
                "hard_dependency" if k in HARD_RELATIONS else "optional_dependency" if k in POSITIVE_RELATIONS else "conflict_or_replacement"
            )}
            for k, v in sorted(kind_stats.items())
        },
        "relation_stats_by_group": graph["group_stats"],
        "relation_edges_by_group": {
            "hard_dependency": hard_dependency_edges,
            "optional_dependency": optional_dependency_edges,
            "conflict_or_replacement": conflict_or_replacement_edges,
        },
        "edges_via_provides": {
            "all_actionable": via_provides_all,
            "positive_dependency": via_provides_positive,
            "conflict_or_replacement": via_provides_conflict,
            "by_kind": via_provides_by_kind,
        },
        "self_target_declarations": self_target,
        "inactive_out_of_scope_by_kind": graph["inactive_by_kind"],
        "active_unmatched_positive_by_kind": positive_unresolved_by_kind,
        "unresolved_hard_dependency_clauses": hard_unmatched,
        "hard_dependency_clauses": hard_clauses,
        "unresolved_hard_dependency_reason_counts": dict(hard_reason_counts.most_common()),
        "unresolved_hard_dependency_packages": dict(hard_unresolved_packages.most_common()),
        "multi_version_pockets_top": dict(sorted(multi_version_pockets.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]),
        "unresolved_targets_by_kind": graph["unresolved_targets_by_kind"],
        "no_match_reasons": graph["no_match_reasons"],
        "arch_qualifiers": graph["qualifier_counts"],
        "arch_restrictions": graph["arch_restriction_counts"],
        "profile_restrictions": graph["profile_restriction_counts"],
        "editions": edition_stats,
        "field_presence_unique_package_versions": dict(sorted(field_presence.items())),
        "outputs": outputs,
    }
    coverage = {
        "schema": SCHEMA,
        "type": "coverage_report",
        "target": lock["target"],
        "licenses": {
            "binary_packages_total": binary_total,
            "binary_packages_with_machine_readable_license_field": license_field_present,
            "source_packages_with_machine_readable_license_field": source_license_field_present,
            "binary_license_coverage_ratio": license_field_present / binary_total if binary_total else 0,
            "source_license_coverage_ratio": source_license_field_present / source_total if source_total else 0,
            "license_note": "Debian/Ubuntu Packages and Sources control schemas have no License field; per-package copyright files and source payloads were not fetched.",
        },
        "interfaces": {
            "package_metadata_interface_fields_unique_package_versions": interface_field_counts,
            "field_count_unit": "unique binary package versions (Package, Version, Architecture)",
            "contents_index_fetched": False,
            "deb_payloads_fetched": False,
            "elf_symbols_or_sonames_extracted": False,
            "systemd_units_or_dbus_services_extracted": False,
            "kernel_modules_or_abi_extracted": False,
            "iso_edition_file_paths": list_counts,
            "iso_file_list_note": "The desktop/live-server .list files enumerate ISO image root files (boot/casper/pool/dists), not installed-system rootfs files; they are not package-attributed and no file contents/contracts are represented.",
        },
        "functionality": {
            "coverage_unit": "package version metadata and declared package relations only",
            "package_metadata_present": {
                "missing_homepage": missing_homepage,
                "missing_sha256": missing_sha256,
                "missing_description": no_description,
            },
            "behavioral_specifications": False,
            "install_closure_resolution_policy": False,
            "edition_manifests": {
                e: {
                    "manifest_deb_packages": s["deb_package_entries"],
                    "manifest_snap_entries": s["snap_entries"],
                    "exact_version_matches_in_archive": s["exact_version_matches"],
                    "name_present_version_differs": s["version_differs"],
                    "package_absent": s["package_absent"],
                }
                for e, s in edition_stats.items()
            },
        },
        "gaps": [
            {
                "id": "G-LICENSE-01",
                "category": "license",
                "severity": "high",
                "root_cause": "Binary Packages/Sources indexes carry no License field; license text lives in debian/copyright inside source packages and /usr/share/doc/*/copyright inside .deb payloads.",
                "observed": {"packages_with_license": license_field_present, "packages_total": binary_total},
                "closure": "Harvest DEP-5/copyright from source packages or .deb payloads with per-package hash provenance.",
            },
            {
                "id": "G-INTERFACE-01",
                "category": "interfaces",
                "severity": "high",
                "root_cause": "Packages/Sources indexes are installer metadata, not a file/ABI/service interface model; Contents indexes and .deb payloads were not fetched, the .list files enumerate live-ISO image root files rather than installed rootfs files, so binaries, libraries, SONAMEs, symbols, config files, systemd/D-Bus units, kernel modules and CLI surfaces are mostly absent.",
                "observed": {
                    "contents_index_fetched": False,
                    "deb_payloads_fetched": False,
                    "commands_field_unique_package_versions": interface_field_counts["Commands"],
                },
                "closure": "Fetch signed Contents indexes and extract ELF symbols/SONAMEs, file ownership, unit/dbus metadata and man/CLI surfaces from .deb payloads.",
            },
            {
                "id": "G-FUNCTIONALITY-01",
                "category": "functionality",
                "severity": "high",
                "root_cause": "The graph models static Debian relation declarations, not installability, co-installability, runtime behavior, service orchestration, device support or agent/tool semantic contracts.",
                "observed": {
                    "relation_clauses": total_relations,
                    "actionable_relation_edges_total": relation_edges_total,
                    "dependency_edges_positive": dependency_edges_total,
                    "conflict_or_replacement_edges": conflict_or_replacement_edges,
                    "active_unmatched_positive_relation_clauses": unresolved_total,
                    "behavioral_specs": False,
                },
                "closure": "Add resolver policy for suites/pinning, install-closure checks, conffile/trigger/diversion semantics, and executable/system tests against compatibility contracts.",
            },
            {
                "id": "G-LICENSE-02",
                "category": "license",
                "severity": "medium",
                "root_cause": "The repository has no project license declaration and the generated inventory scripts/data carry no asserted license; upstream Ubuntu archive metadata licenses differ from package licenses.",
                "observed": {"project_license_file": False, "package_license_ratio": 0.0},
                "closure": "Choose a project license separately and record per-package licenses; keep upstream provenance notices for Ubuntu keyring/archive data.",
            },
            {
                "id": "G-SCOPE-01",
                "category": "scope",
                "severity": "medium",
                "root_cause": "Scope is amd64 package indexes only; Ubuntu also publishes amd64v3 and other architectures, and multiarch foreign-architecture dependencies cannot resolve inside this scope.",
                "observed": {
                    "architectures": sorted(arch_counts),
                    "foreign_arch_qualifier_alternatives": sum(v for k, v in graph["qualifier_counts"].items() if k not in ("(none)", "any", "native", "amd64")),
                    "inactive_out_of_scope_positive_relation_clauses": inactive_positive,
                },
                "closure": "Add explicit edition/architecture manifests for each target architecture and multiarch resolution policy.",
            },
            {
                "id": "G-SOLVER-01",
                "category": "dependency_graph",
                "severity": "medium",
                "root_cause": "Edges connect every actionable candidate package version across all suites to relation clauses; suite priority, apt pinning, alternatives selection, provides choice and conflict/break SAT semantics are not resolved into a chosen install set.",
                "observed": {
                    "dependency_edges_positive": dependency_edges_total,
                    "hard_dependency_edges": hard_dependency_edges,
                    "optional_dependency_edges": optional_dependency_edges,
                    "conflict_or_replacement_edges": conflict_or_replacement_edges,
                    "hard_unmatched_clauses": hard_unmatched,
                    "active_unmatched_positive_relation_clauses": unresolved_total,
                    "inactive_out_of_scope_positive_relation_clauses": inactive_positive,
                    "dependency_resolution_policy": False,
                    "pockets_with_multiple_binary_versions": len(multi_version_pockets),
                },
                "closure": "Implement explicit release-pocket priority and candidate selection policy plus solver-level verification of closures and conflicts.",
            },
            {
                "id": "G-ARCHIVE-01",
                "category": "archive_metadata",
                "severity": "medium",
                "root_cause": "Signed archive indexes are a moving publication with stale/dangling metadata: some binary versions have no matching source version in the same snapshot, some hard dependencies have no satisfier inside amd64 scoped pockets, the same package version can appear in two pockets with different Filename/Section, and pockets can retain multiple binary versions.",
                "observed": {
                    "binary_packages_without_matching_source_version": source_unmatched_bins,
                    "binary_packages_with_source_name_present_but_version_absent": graph["source_unmatched_name_present"],
                    "unmatched_hard_dependency_clauses": hard_unmatched,
                    "unmatched_hard_dependency_reasons": dict(hard_reason_counts.most_common()),
                    "same_version_duplicate_field_conflicts": len(binary_stats["duplicate_field_conflicts"]),
                    "source_duplicate_field_conflicts": len(source_stats["duplicate_field_conflicts"]),
                    "pockets_with_multiple_binary_versions": len(multi_version_pockets),
                    "self_targeted_conflict_break_replace_clauses": self_target["raw_clauses"],
                    "self_targeted_candidates_ignored": self_target["ignored_self_candidates"],
                    "direct_self_targeted_candidates_ignored": self_target["ignored_self_candidates_direct"],
                    "via_provides_self_targeted_candidates_ignored": self_target["ignored_self_candidates_via_provides"],
                    "self_target_only_matched_clauses": self_target["ignored_self_only_clauses"],
                },
                "closure": "Model per-origin variants and source/binary publication drift explicitly; add candidate priority policy and verify closure against real apt/dpkg state or a pinned fully consistent snapshot.",
            },
            {
                "id": "G-MANIFEST-01",
                "category": "authenticity_and_drift",
                "severity": "medium",
                "root_cause": "Official ISO .manifest/.list files are not individually listed in Ubuntu's signed SHA256SUMS (which signs images), and the 26.04.1 manifests freeze package versions at release time while the archive snapshot includes later 2026-12-26 updates/security pockets.",
                "observed": {
                    "manifest_authentication": "signed SHA256SUMS covers images only; manifests/lists frozen by lock sha256",
                    "manifest_exact_version_matches": manifest_exact,
                    "manifest_version_differs": manifest_differs,
                    "manifest_package_absent": manifest_absent,
                },
                "closure": "Verify manifests inside downloaded ISOs or signed cloud-image checksum files; acquire per-image manifest drift reports for every supported edition/architecture.",
            },
            {
                "id": "G-SNAP-01",
                "category": "coverage_scope",
                "severity": "high",
                "root_cause": "Official desktop and live-server image manifests include snaps delivered by snap channels rather than apt Packages indexes; manifests preserve snap name, channel and revision metadata, but snap contents and content hashes are outside this archive inventory.",
                "observed": {"snap_entries_by_edition": {e: edition_stats[e]["snap_entries"] for e in edition_stats}, "snaps": {e: edition_stats[e]["snaps"] for e in edition_stats if edition_stats[e]["snaps"]}},
                "closure": "Model snap/channel delivery as a separate origin with pinned revisions/hashes, or define BloodOS replacements for image-required snaps.",
            },
            {
                "id": "G-EDITION-01",
                "category": "coverage_scope",
                "severity": "medium",
                "root_cause": "Edition coverage is limited to amd64 desktop, live-server and WSL manifests plus desktop/live-server ISO image file lists; preinstalled server images, cloud images, netboot and other desktop flavours are not individually acquired, and snap entries are separate from deb packages.",
                "observed": {"editions": {e: {"deb_packages": edition_stats[e]["deb_package_entries"], "snaps": edition_stats[e]["snap_entries"]} for e in edition_stats}},
                "closure": "Acquire signed manifests/lists for preinstalled/cloud/netboot and derivative edition images and map each to archive package versions.",
            },
            {
                "id": "G-BUILDGRAPH-01",
                "category": "dependency_graph",
                "severity": "medium",
                "root_cause": "Source Packages indexes are inventoried and retain Build-Depends* fields, but source tarballs/debian packaging are not fetched and build-dependency resolution/build reproducibility are not modeled.",
                "observed": {"source_packages": source_total, "build_graph_edges": 0},
                "closure": "Resolve Build-Depends*/Build-Conflicts* against binary candidates and verify source hashes/dsc signatures.",
            },
            {
                "id": "G-TRUST-01",
                "category": "authenticity_and_trust_root",
                "severity": "medium",
                "root_cause": "The reproducible suite trusts the keyring hash-locked inside the same repository plus hardcoded fingerprint constants; independent keyserver/provenance corroboration is external to the suite. The five .manifest/.list side files are unsigned, HTTPS-retrieved and only repo-lock-hash-frozen, and SHA256SUMS.gpg is itself hash-locked in that unsigned lock.",
                "observed": {
                    "keyring_sha256": keyring_sha256,
                    "archive_key_fingerprint": lock["signing"]["archive_key_fingerprint"],
                    "cd_key_fingerprint": lock["signing"]["cd_key_fingerprint"],
                    "manifests_individually_signed": False,
                    "keyring_lock_url": "",
                    "external_trust_source_verified_in_suite": False,
                },
                "closure": "Pin the keyring from an externally witnessed signed artifact/trust root, record revocation/expiry checks, verify manifests inside signed ISO/image metadata, and keep keyring-substitution regression tests.",
            },
            {
                "id": "G-DATA-01",
                "category": "scope",
                "severity": "low",
                "root_cause": "Only the four signed archive pockets at one snapshot and four amd64 components are modeled; PPAs/snaps/third-party repositories, package contents and debconf/config state are outside scope.",
                "observed": {"suites": lock["suites"], "components": lock["components"], "snapshot": lock["target"]["snapshot"]},
                "closure": "Declare supported origins/editions and extend snapshots/contents only where Ubuntu-equivalent behavior requires them.",
            },
        ],
    }

    outputs["summary"] = write_json(summary_path, summary)
    outputs["coverage"] = write_json(coverage_path, coverage)
    build_lock = {
        "schema": SCHEMA,
        "type": "build_lock",
        "input_lock_sha256": lock_sha,
        "target": lock["target"],
        "outputs": {
            k: {"path": v["path"], "sha256": v["sha256"], "bytes": v["bytes"],
                **({"records": v["records"]} if "records" in v else {})}
            for k, v in sorted(outputs.items())
        },
    }
    build_lock_record = write_json(lockout_path, build_lock)
    return {"summary": summary, "coverage": coverage, "build_lock": build_lock, "build_lock_file": build_lock_record}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(INVENTORY / "dist"))
    ap.add_argument("--skip-signature-check", action="store_true")
    args = ap.parse_args()
    result = build(Path(args.out_dir), verify=not args.skip_signature_check)
    s = result["summary"]
    print(json.dumps({
        "status": "built",
        "out_dir": args.out_dir,
        "binary_package_versions": s["counts"]["binary_package_versions_unique"],
        "source_package_versions": s["counts"]["source_package_versions_unique"],
        "relation_clauses": s["counts"]["relation_clauses"],
        "actionable_relation_edges_total": s["counts"]["actionable_relation_edges_total"],
        "dependency_edges_positive": s["counts"]["dependency_edges_positive"],
        "conflict_or_replacement_edges": s["counts"]["conflict_or_replacement_edges"],
        "active_unmatched_positive_relation_clauses": s["counts"]["active_unmatched_positive_relation_clauses"],
        "inactive_out_of_scope_relation_clauses": s["counts"]["inactive_out_of_scope_relation_clauses"],
        "self_target_candidates_ignored": s["counts"]["self_target_candidates_ignored"],
        "parse_errors": s["counts"]["parse_errors"],
        "hard_unmatched_clauses": s["unresolved_hard_dependency_clauses"],
        "outputs": {k: {"bytes": v["bytes"], "records": v.get("records")} for k, v in s["outputs"].items()},
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
