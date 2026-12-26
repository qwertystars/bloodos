#!/usr/bin/env python3
"""Offline, stdlib-only validator for BloodOS central coordination artifacts.

The validator is read-only. It verifies JSON structure and cross-references,
evidence anchors, test selectors, dependency acyclicity, actual/proposed
repository separation, temporary dependency removal fields, release criteria,
relative documentation links, and the no-duplicated-live-counts policy.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

SCHEMA = 1
REQUIRED_MANIFEST_IDS = {
    "root_causes",
    "dependency_graph",
    "repositories",
    "status",
    "temporary_dependencies",
    "release_criteria",
    "validator",
    "validator_tests",
}
BANNED_METRIC_KEYS = {
    "observed",
    "observed_counts",
    "snapshot_counts",
    "counts",
    "package_counts",
    "edge_counts",
    "record_counts",
    "metric_values",
    "summary_totals",
}
ALLOWED_TEST_STATES = {"present", "required"}
ALLOWED_LAYERS = {f"L{i}" for i in range(10)}
ALLOWED_SEVERITIES = {"high", "medium", "low"}
ALLOWED_NODE_KINDS = {"workstream", "gate", "artifact", "decision"}
ALLOWED_RELATIONS = {"requires", "blocks", "produces", "validates"}
ALLOWED_REPO_KINDS = {"actual_local", "actual_external", "proposed"}
ALLOWED_TEMP_CATEGORIES = {
    "bootstrap_seed",
    "temporary_toolchain",
    "scratch_cache",
    "host_only_validation_tool",
    "system_runtime_dependency",
    "managed_ephemeral",
}
ALLOWED_RELEASE_STATUSES = {"not_met", "partial", "met", "not_started"}


class CoordinationError(ValueError):
    """Raised when a coordination artifact violates the contract."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CoordinationError(message)


def _require_nonempty_str(value: Any, where: str) -> None:
    _require(isinstance(value, str) and bool(value.strip()), f"{where}: expected nonempty string")


def _require_str_list(value: Any, where: str, allow_empty: bool = False) -> None:
    _require(isinstance(value, list), f"{where}: expected list")
    if not allow_empty:
        _require(bool(value), f"{where}: must not be empty")
    for i, item in enumerate(value):
        _require_nonempty_str(item, f"{where}[{i}]")


def _safe_relative_path(root: Path, rel: Any, where: str) -> Path:
    _require_nonempty_str(rel, where)
    p = Path(rel)
    _require(not p.is_absolute(), f"{where}: path must be repository-relative: {rel!r}")
    root_resolved = root.resolve()
    candidate = (root / p).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise CoordinationError(f"{where}: path escapes repository: {rel!r}") from exc
    return candidate


def load_json(root: Path, rel: str) -> dict[str, Any]:
    path = _safe_relative_path(root, rel, "load_json")
    _require(path.is_file(), f"{rel}: missing JSON file")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CoordinationError(f"{rel}: invalid JSON: {exc}") from exc
    _require(isinstance(data, dict), f"{rel}: top-level JSON value must be an object")
    _require(data.get("schema") == SCHEMA, f"{rel}: schema must be {SCHEMA}")
    return data


def resolve_json_pointer(doc: Any, pointer: str) -> Any:
    _require(pointer.startswith("/"), f"JSON pointer must start with '/': {pointer!r}")
    cur = doc
    for raw in pointer.split("/")[1:]:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            _require(token in cur, f"JSON pointer segment {token!r} not found in {pointer!r}")
            cur = cur[token]
        elif isinstance(cur, list):
            _require(token.isdigit(), f"JSON pointer list index must be integer: {token!r}")
            idx = int(token)
            _require(idx < len(cur), f"JSON pointer index {idx} out of range in {pointer!r}")
            cur = cur[idx]
        else:
            raise CoordinationError(f"JSON pointer cannot traverse scalar at {token!r} in {pointer!r}")
    return cur


def json_contains(value: Any, needle: Any) -> bool:
    if isinstance(value, dict):
        return any(json_contains(v, needle) for v in value.values())
    if isinstance(value, list):
        return any(json_contains(v, needle) for v in value)
    if isinstance(needle, bool):
        return isinstance(value, bool) and value is needle
    if isinstance(needle, (int, float)) and not isinstance(needle, bool):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value == needle
    return type(value) is type(needle) and value == needle


def markdown_headings(text: str) -> set[str]:
    headings: set[str] = set()
    for line in text.splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if m:
            headings.add(m.group(1).strip())
    return headings


def validate_evidence_ref(root: Path, ref: Any, where: str) -> None:
    _require(isinstance(ref, dict), f"{where}: evidence must be an object")
    path = ref.get("path")
    target = _safe_relative_path(root, path, f"{where}.path")
    _require(target.is_file(), f"{where}: evidence file missing: {path!r}")

    if "heading" in ref:
        _require_nonempty_str(ref["heading"], f"{where}.heading")
        _require(target.suffix.lower() == ".md", f"{where}: heading selector requires Markdown file: {path!r}")
        text = target.read_text(encoding="utf-8")
        headings = markdown_headings(text)
        _require(
            ref["heading"] in headings,
            f"{where}: heading not found in {path}: {ref['heading']!r}",
        )
    if "json_pointer" in ref:
        _require(target.suffix.lower() == ".json", f"{where}: json_pointer requires JSON file: {path!r}")
        doc = json.loads(target.read_text(encoding="utf-8"))
        value = resolve_json_pointer(doc, ref["json_pointer"])
        if "json_contains" in ref:
            needle = ref["json_contains"]
            _require(
                json_contains(value, needle),
                f"{where}: {path}#{ref['json_pointer']} does not contain {needle!r}",
            )
    if "contains" in ref:
        _require_nonempty_str(ref["contains"], f"{where}.contains")
        try:
            text = target.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise CoordinationError(f"{where}: contains selector on non-UTF8 file {path!r}") from exc
        _require(ref["contains"] in text, f"{where}: substring not found in {path}: {ref['contains']!r}")


def validate_evidence_list(root: Path, refs: Any, where: str) -> None:
    _require(isinstance(refs, list) and bool(refs), f"{where}: expected nonempty evidence list")
    for i, ref in enumerate(refs):
        validate_evidence_ref(root, ref, f"{where}[{i}]")


def test_symbol_present(text: str, symbol: str) -> bool:
    return re.search(rf"(?m)^\s*def\s+{re.escape(symbol)}\s*\(", text) is not None


def validate_test_selector(root: Path, test: Any, where: str) -> None:
    _require(isinstance(test, dict), f"{where}: test selector must be an object")
    state = test.get("state")
    _require(state in ALLOWED_TEST_STATES, f"{where}.state: expected one of {sorted(ALLOWED_TEST_STATES)}")
    path = test.get("path")
    target = _safe_relative_path(root, path, f"{where}.path")
    _require("symbol" in test or "contains" in test, f"{where}: need symbol or contains")
    if "symbol" in test:
        _require_nonempty_str(test["symbol"], f"{where}.symbol")
    if "contains" in test:
        _require_nonempty_str(test["contains"], f"{where}.contains")
    if state == "present":
        _require(target.is_file(), f"{where}: present test file missing: {path!r}")
    elif not target.exists():
        # Future test target is allowed for required selectors.
        return

    if not target.is_file():
        raise CoordinationError(f"{where}: test path is not a file: {path!r}")
    text = target.read_text(encoding="utf-8")
    found = True
    if "symbol" in test:
        found = found and test_symbol_present(text, test["symbol"])
    if "contains" in test:
        found = found and (test["contains"] in text)
    if state == "present":
        _require(found, f"{where}: declared present test not found in {path!r}: {test!r}")
    else:
        _require(
            not found,
            f"{where}: required test now appears in {path!r}; update its state/register entry: {test!r}",
        )


def validate_test_list(root: Path, tests: Any, where: str, require_nonempty: bool = False) -> None:
    _require(isinstance(tests, list), f"{where}: expected tests list")
    if require_nonempty:
        _require(bool(tests), f"{where}: must list at least one present or required test")
    for i, test in enumerate(tests):
        validate_test_selector(root, test, f"{where}[{i}]")


def detect_cycle(node_ids: Iterable[str], edges: list[tuple[str, str]], label: str) -> None:
    adjacency: dict[str, list[str]] = {node: [] for node in node_ids}
    for src, dst in edges:
        adjacency.setdefault(src, []).append(dst)
    visiting: set[str] = set()
    visited: set[str] = set()
    stack: list[str] = []

    def visit(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            start = stack.index(node)
            raise CoordinationError(f"{label}: dependency cycle detected: {' -> '.join(stack[start:] + [node])}")
        visiting.add(node)
        stack.append(node)
        for nxt in adjacency.get(node, []):
            visit(nxt)
        stack.pop()
        visiting.remove(node)
        visited.add(node)

    for node in sorted(adjacency):
        visit(node)


def validate_manifest(root: Path) -> dict[str, Any]:
    manifest = load_json(root, "coordination/manifest.json")
    _require(manifest.get("type") == "coordination_manifest", "manifest: wrong type")
    _require_nonempty_str(manifest.get("purpose"), "manifest.purpose")
    artifacts = manifest.get("artifacts")
    _require(isinstance(artifacts, list) and bool(artifacts), "manifest.artifacts: expected nonempty list")
    ids: set[str] = set()
    listed_paths: set[str] = set()
    for i, art in enumerate(artifacts):
        where = f"manifest.artifacts[{i}]"
        _require(isinstance(art, dict), f"{where}: expected object")
        for key in ("id", "path", "type", "role"):
            _require_nonempty_str(art.get(key), f"{where}.{key}")
        _require(art["id"] not in ids, f"{where}: duplicate artifact id {art['id']!r}")
        ids.add(art["id"])
        target = _safe_relative_path(root, art["path"], f"{where}.path")
        _require(target.is_file(), f"{where}: artifact file missing: {art['path']!r}")
        _require(art["path"] not in listed_paths, f"{where}: duplicate artifact path {art['path']!r}")
        listed_paths.add(art["path"])
        if target.suffix == ".json":
            doc = json.loads(target.read_text(encoding="utf-8"))
            _require(
                doc.get("type") == art["type"],
                f"{where}: declared type {art['type']!r} != JSON type {doc.get('type')!r}",
            )
    missing_ids = REQUIRED_MANIFEST_IDS - ids
    _require(not missing_ids, f"manifest: missing required artifact ids: {sorted(missing_ids)}")
    top_json = {f"coordination/{p.name}" for p in (root / "coordination").glob("*.json") if p.name != "manifest.json"}
    unlisted = top_json - listed_paths
    _require(not unlisted, f"manifest: coordination JSON files not listed: {sorted(unlisted)}")
    return manifest


def validate_root_causes(root: Path) -> dict[str, Any]:
    data = load_json(root, "coordination/root-causes.json")
    _require(data.get("type") == "root_cause_register", "root-causes: wrong type")
    policy = data.get("policy")
    _require(isinstance(policy, dict), "root-causes.policy: expected object")
    status_legend = policy.get("status_legend")
    _require(isinstance(status_legend, dict) and bool(status_legend), "root-causes: missing status_legend")
    severity_legend = policy.get("severity_legend")
    _require(isinstance(severity_legend, dict) and bool(severity_legend), "root-causes: missing severity_legend")
    entries = data.get("entries")
    _require(isinstance(entries, list) and bool(entries), "root-causes.entries: expected nonempty list")

    ids: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    for i, entry in enumerate(entries):
        where = f"root-causes.entries[{i}]"
        _require(isinstance(entry, dict), f"{where}: expected object")
        eid = entry.get("id")
        _require(isinstance(eid, str) and re.fullmatch(r"RC-[A-Z0-9-]+", eid or "") is not None, f"{where}.id: bad id {eid!r}")
        _require(eid not in by_id, f"{where}: duplicate root cause id {eid!r}")
        ids.append(eid)
        by_id[eid] = entry
        for key in ("title", "category", "summary"):
            _require_nonempty_str(entry.get(key), f"{where}.{key}")
        _require(entry.get("status") in status_legend, f"{where}.status: unknown {entry.get('status')!r}")
        _require(entry.get("severity") in ALLOWED_SEVERITIES, f"{where}.severity: invalid")
        layers = entry.get("layers")
        _require(isinstance(layers, list) and bool(layers), f"{where}.layers: expected nonempty list")
        for layer in layers:
            _require(layer in ALLOWED_LAYERS, f"{where}.layers: invalid layer {layer!r}")
        validate_evidence_list(root, entry.get("evidence"), f"{where}.evidence")
        validate_test_list(root, entry.get("tests"), f"{where}.tests", require_nonempty=True)
        _require_str_list(entry.get("closure_criteria"), f"{where}.closure_criteria")
        source_ids = entry.get("source_ids")
        _require(isinstance(source_ids, list), f"{where}.source_ids: expected list")
        for sid in source_ids:
            _require_nonempty_str(sid, f"{where}.source_ids")
        related = entry.get("related")
        _require(isinstance(related, list), f"{where}.related: expected list")
        for rid in related:
            _require_nonempty_str(rid, f"{where}.related")

    for eid, entry in by_id.items():
        for rid in entry.get("related", []):
            _require(rid in by_id, f"root-causes {eid}: related root cause missing: {rid!r}")

    pending_ids = policy.get("pending_regeneration_ids")
    _require(isinstance(pending_ids, list), "root-causes.policy.pending_regeneration_ids: expected list")
    for pid in pending_ids:
        _require(pid in by_id, f"root-causes: pending id missing from entries: {pid!r}")
    for eid, entry in by_id.items():
        should_be_pending = eid in pending_ids
        is_pending = entry.get("status") == "open_pending_regeneration"
        _require(
            should_be_pending == is_pending,
            f"root-causes {eid}: pending_regeneration_ids/status mismatch",
        )

    # Every published coverage gap must be indexed, and no source_id may become stale.
    coverage_path = _safe_relative_path(root, "inventory/dist/coverage.json", "coverage")
    if coverage_path.is_file():
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        gaps = coverage.get("gaps")
        _require(isinstance(gaps, list), "inventory coverage.json: gaps must be a list")
        published = {g.get("id") for g in gaps if isinstance(g, dict) and isinstance(g.get("id"), str)}
        indexed = {sid for e in entries for sid in e.get("source_ids", [])}
        missing = published - indexed
        stale = indexed - published
        _require(not missing, f"root-causes: coverage gaps not indexed: {sorted(missing)}")
        _require(not stale, f"root-causes: source_ids not present in coverage gaps: {sorted(stale)}")
    return data


def validate_dependency_graph(root: Path, root_cause_ids: set[str]) -> dict[str, Any]:
    data = load_json(root, "coordination/dependency-graph.json")
    _require(data.get("type") == "dependency_graph", "dependency-graph: wrong type")
    state_legend = data.get("state_legend")
    _require(isinstance(state_legend, dict) and bool(state_legend), "dependency-graph: missing state_legend")
    nodes = data.get("nodes")
    edges = data.get("edges")
    _require(isinstance(nodes, list) and bool(nodes), "dependency-graph.nodes: expected nonempty list")
    _require(isinstance(edges, list), "dependency-graph.edges: expected list")

    node_ids: set[str] = set()
    for i, node in enumerate(nodes):
        where = f"dependency-graph.nodes[{i}]"
        _require(isinstance(node, dict), f"{where}: expected object")
        for key in ("id", "title", "summary"):
            _require_nonempty_str(node.get(key), f"{where}.{key}")
        nid = node["id"]
        _require(nid not in node_ids, f"{where}: duplicate node id {nid!r}")
        node_ids.add(nid)
        _require(node.get("kind") in ALLOWED_NODE_KINDS, f"{where}.kind: invalid")
        _require(node.get("state") in state_legend, f"{where}.state: unknown {node.get('state')!r}")
        validate_evidence_list(root, node.get("evidence"), f"{where}.evidence")
        rc_list = node.get("root_causes")
        _require(isinstance(rc_list, list), f"{where}.root_causes: expected list")
        for rid in rc_list:
            _require(rid in root_cause_ids, f"{where}.root_causes: unknown root cause {rid!r}")

    seen_edges: set[tuple[str, str, str]] = set()
    graph_edges: list[tuple[str, str]] = []
    for i, edge in enumerate(edges):
        where = f"dependency-graph.edges[{i}]"
        _require(isinstance(edge, dict), f"{where}: expected object")
        src = edge.get("from")
        dst = edge.get("to")
        rel = edge.get("relation")
        _require_nonempty_str(edge.get("reason"), f"{where}.reason")
        _require(src in node_ids, f"{where}.from: unknown node {src!r}")
        _require(dst in node_ids, f"{where}.to: unknown node {dst!r}")
        _require(src != dst, f"{where}: self edge on {src!r}")
        _require(rel in ALLOWED_RELATIONS, f"{where}.relation: invalid {rel!r}")
        key = (src, dst, rel)
        _require(key not in seen_edges, f"{where}: duplicate edge {key!r}")
        seen_edges.add(key)
        graph_edges.append((src, dst))

    detect_cycle(node_ids, graph_edges, "dependency-graph")
    return data


def validate_repositories(root: Path) -> dict[str, Any]:
    data = load_json(root, "coordination/repositories.json")
    _require(data.get("type") == "repository_registry", "repositories: wrong type")
    entries = data.get("entries")
    _require(isinstance(entries, list) and bool(entries), "repositories.entries: expected nonempty list")
    ids: set[str] = set()
    for i, entry in enumerate(entries):
        where = f"repositories.entries[{i}]"
        _require(isinstance(entry, dict), f"{where}: expected object")
        for key in ("id", "name", "scope"):
            _require_nonempty_str(entry.get(key), f"{where}.{key}")
        eid = entry["id"]
        _require(eid not in ids, f"{where}: duplicate repository id {eid!r}")
        ids.add(eid)
        kind = entry.get("kind")
        status = entry.get("status")
        _require(kind in ALLOWED_REPO_KINDS, f"{where}.kind: invalid {kind!r}")
        _require(isinstance(entry.get("exists"), bool), f"{where}.exists: expected boolean")
        if kind == "actual_local":
            _require(status == "actual", f"{where}: actual_local status must be 'actual'")
            _require(entry["exists"] is True, f"{where}: actual_local exists must be true")
            target = _safe_relative_path(root, entry.get("path"), f"{where}.path")
            _require(target.is_dir(), f"{where}: actual_local directory missing: {entry.get('path')!r}")
            validate_evidence_list(root, entry.get("evidence"), f"{where}.evidence")
        elif kind == "actual_external":
            _require(status == "actual", f"{where}: actual_external status must be 'actual'")
            _require(entry["exists"] is True, f"{where}: actual_external exists must be true")
            url = entry.get("url")
            _require(isinstance(url, str) and url.startswith("https://"), f"{where}.url: expected https URL")
            pins = entry.get("pins")
            _require(isinstance(pins, list) and bool(pins), f"{where}.pins: expected nonempty pin list")
            for j, pin in enumerate(pins):
                _require(isinstance(pin, dict), f"{where}.pins[{j}]: expected object")
                _require_nonempty_str(pin.get("kind"), f"{where}.pins[{j}].kind")
                _require_nonempty_str(pin.get("ref"), f"{where}.pins[{j}].ref")
                pin_facts = [k for k in pin if k not in {"kind", "ref"} and isinstance(pin[k], str) and pin[k].strip()]
                _require(bool(pin_facts), f"{where}.pins[{j}]: pin needs at least one immutable identifier/hash")
            validate_evidence_list(root, entry.get("evidence"), f"{where}.evidence")
        elif kind == "proposed":
            _require(status == "proposed", f"{where}: proposed status must be 'proposed'")
            _require(entry["exists"] is False, f"{where}: proposed repository must set exists=false")
            _require(entry.get("path") is None, f"{where}: proposed repository must not declare a path")
            validate_evidence_list(root, entry.get("rationale_evidence"), f"{where}.rationale_evidence")
    return data


def validate_status(root: Path, node_ids: set[str], root_cause_ids: set[str]) -> dict[str, Any]:
    data = load_json(root, "coordination/status.json")
    _require(data.get("type") == "implementation_and_compatibility_status", "status: wrong type")
    legend = data.get("status_legend")
    _require(isinstance(legend, dict) and bool(legend), "status: missing status_legend")
    target = data.get("target")
    _require(isinstance(target, dict), "status.target: expected object")
    _require_nonempty_str(target.get("release"), "status.target.release")
    validate_evidence_list(root, target.get("evidence"), "status.target.evidence")
    implementation = data.get("implementation")
    _require(isinstance(implementation, list) and bool(implementation), "status.implementation: expected list")
    ids: set[str] = set()
    for i, item in enumerate(implementation):
        where = f"status.implementation[{i}]"
        _require(isinstance(item, dict), f"{where}: expected object")
        for key in ("id", "maturity", "summary"):
            _require_nonempty_str(item.get(key), f"{where}.{key}")
        item_id = item["id"]
        _require(item_id not in ids, f"{where}: duplicate id {item_id!r}")
        ids.add(item_id)
        _require(item.get("status") in legend, f"{where}.status: unknown {item.get('status')!r}")
        node = item.get("workstream_node")
        _require(node in node_ids, f"{where}.workstream_node: unknown graph node {node!r}")
        validate_evidence_list(root, item.get("evidence"), f"{where}.evidence")
        for rid in item.get("known_root_causes", []):
            _require(rid in root_cause_ids, f"{where}.known_root_causes: unknown root cause {rid!r}")
        _require(isinstance(item.get("known_root_causes"), list), f"{where}.known_root_causes: expected list")
        if "tests" in item:
            validate_test_list(root, item["tests"], f"{where}.tests")

    compat = data.get("compatibility")
    _require(isinstance(compat, dict), "status.compatibility: expected object")
    _require(compat.get("contract_status") in {"open", "decided", "partial"}, "status.compatibility.contract_status: invalid")
    _require_str_list(compat.get("open_questions"), "status.compatibility.open_questions")
    surfaces = compat.get("actual_surfaces")
    _require(isinstance(surfaces, list) and bool(surfaces), "status.compatibility.actual_surfaces: expected list")
    surface_ids: set[str] = set()
    for i, surface in enumerate(surfaces):
        where = f"status.compatibility.actual_surfaces[{i}]"
        _require(isinstance(surface, dict), f"{where}: expected object")
        for key in ("id", "status", "summary"):
            _require_nonempty_str(surface.get(key), f"{where}.{key}")
        _require(surface["id"] not in surface_ids, f"{where}: duplicate id {surface['id']!r}")
        surface_ids.add(surface["id"])
        validate_evidence_list(root, surface.get("evidence"), f"{where}.evidence")
        _require(isinstance(surface.get("known_root_causes"), list), f"{where}.known_root_causes: expected list")
        for rid in surface.get("known_root_causes", []):
            _require(rid in root_cause_ids, f"{where}.known_root_causes: unknown root cause {rid!r}")
    _require_str_list(compat.get("non_claims"), "status.compatibility.non_claims")

    component_models = data.get("component_models")
    if component_models is not None:
        _require(isinstance(component_models, dict), "status.component_models: expected object")
        _require_nonempty_str(component_models.get("policy"), "status.component_models.policy")
        model_entries = {k: v for k, v in component_models.items() if k != "policy"}
        _require(bool(model_entries), "status.component_models: expected model entries")
        for model_id, model in model_entries.items():
            where = f"status.component_models.{model_id}"
            _require(isinstance(model, dict), f"{where}: expected object")
            for key in ("status", "maturity"):
                if key in model:
                    _require_nonempty_str(model[key], f"{where}.{key}")
            _require_nonempty_str(model.get("status"), f"{where}.status")
            node = model.get("workstream_node")
            _require(node in node_ids, f"{where}.workstream_node: unknown graph node {node!r}")
            source_path = model.get("source_path")
            source_target = _safe_relative_path(root, source_path, f"{where}.source_path")
            _require(source_target.is_dir(), f"{where}.source_path: directory missing: {source_path!r}")
            for key in ("implemented_scope", "verification_scope", "remaining_verification_gaps"):
                _require_str_list(model.get(key), f"{where}.{key}")
            validate_evidence_list(root, model.get("evidence"), f"{where}.evidence")
            validate_test_list(root, model.get("tests"), f"{where}.tests", require_nonempty=True)
            rc_list = model.get("root_causes")
            _require(isinstance(rc_list, list) and bool(rc_list), f"{where}.root_causes: expected nonempty list")
            for rid in rc_list:
                _require(rid in root_cause_ids, f"{where}.root_causes: unknown root cause {rid!r}")
    return data


def validate_temporary_dependencies(root: Path, root_cause_ids: set[str]) -> dict[str, Any]:
    data = load_json(root, "coordination/temporary-dependencies.json")
    _require(data.get("type") == "temporary_dependency_removal", "temporary-dependencies: wrong type")
    legend = data.get("status_legend")
    _require(isinstance(legend, dict) and bool(legend), "temporary-dependencies: missing status_legend")
    entries = data.get("entries")
    _require(isinstance(entries, list) and bool(entries), "temporary-dependencies.entries: expected list")
    ids: set[str] = set()
    for i, entry in enumerate(entries):
        where = f"temporary-dependencies.entries[{i}]"
        _require(isinstance(entry, dict), f"{where}: expected object")
        for key in ("id", "title", "location", "why_present", "removal_trigger"):
            _require_nonempty_str(entry.get(key), f"{where}.{key}")
        eid = entry["id"]
        _require(eid not in ids, f"{where}: duplicate id {eid!r}")
        ids.add(eid)
        _require(entry.get("category") in ALLOWED_TEMP_CATEGORIES, f"{where}.category: invalid")
        _require(entry.get("status") in legend, f"{where}.status: unknown {entry.get('status')!r}")
        _require_str_list(entry.get("removal_criteria"), f"{where}.removal_criteria")
        _require_str_list(entry.get("verification"), f"{where}.verification")
        validate_evidence_list(root, entry.get("evidence"), f"{where}.evidence")
        _require(isinstance(entry.get("related_root_causes"), list), f"{where}.related_root_causes: expected list")
        for rid in entry.get("related_root_causes", []):
            _require(rid in root_cause_ids, f"{where}.related_root_causes: unknown root cause {rid!r}")
    return data


def validate_release_criteria(root: Path, root_cause_ids: set[str]) -> dict[str, Any]:
    data = load_json(root, "coordination/release-criteria.json")
    _require(data.get("type") == "release_criteria", "release-criteria: wrong type")
    _require_nonempty_str(data.get("goal"), "release-criteria.goal")
    rules = data.get("rules")
    _require(isinstance(rules, dict) and bool(rules), "release-criteria.rules: expected object")
    for key, value in rules.items():
        _require_nonempty_str(value, f"release-criteria.rules.{key}")
    dims = data.get("required_dimensions")
    _require_str_list(dims, "release-criteria.required_dimensions")
    _require(len(dims) == len(set(dims)), "release-criteria.required_dimensions: duplicate dimension")
    gates = data.get("gates")
    _require(isinstance(gates, list) and bool(gates), "release-criteria.gates: expected nonempty list")
    gate_ids: set[str] = set()
    for i, gate in enumerate(gates):
        where = f"release-criteria.gates[{i}]"
        _require(isinstance(gate, dict), f"{where}: expected object")
        gid = gate.get("id")
        _require(isinstance(gid, str) and re.fullmatch(r"G-[A-Z0-9-]+", gid or "") is not None, f"{where}.id: bad id")
        _require(gid not in gate_ids, f"{where}: duplicate gate id {gid!r}")
        gate_ids.add(gid)
        _require_nonempty_str(gate.get("title"), f"{where}.title")
        _require(gate.get("current_status") in ALLOWED_RELEASE_STATUSES, f"{where}.current_status: invalid")
        for key in ("requirements", "evidence_required", "validation"):
            _require_str_list(gate.get(key), f"{where}.{key}")
        gdims = gate.get("goal_dimensions")
        _require_str_list(gdims, f"{where}.goal_dimensions")
        for dim in gdims:
            _require(dim in dims, f"{where}.goal_dimensions: unknown dimension {dim!r}")
        _require(isinstance(gate.get("blocked_by_root_causes"), list), f"{where}.blocked_by_root_causes: expected list")
        for rid in gate.get("blocked_by_root_causes", []):
            _require(rid in root_cause_ids, f"{where}.blocked_by_root_causes: unknown root cause {rid!r}")
        deps = gate.get("depends_on_gates")
        _require(isinstance(deps, list), f"{where}.depends_on_gates: expected list")
        for dep in deps:
            _require_nonempty_str(dep, f"{where}.depends_on_gates")
        if gate["current_status"] == "met":
            validate_evidence_list(root, gate.get("met_evidence"), f"{where}.met_evidence")

    gate_dep_edges: list[tuple[str, str]] = []
    for i, gate in enumerate(gates):
        for dep in gate.get("depends_on_gates", []):
            _require(dep in gate_ids, f"release-criteria.gates[{i}]: unknown dependency gate {dep!r}")
            _require(dep != gate["id"], f"release-criteria.gates[{i}]: self dependency")
            gate_dep_edges.append((dep, gate["id"]))
    detect_cycle(gate_ids, gate_dep_edges, "release-criteria gates")

    covered = {dim for gate in gates for dim in gate.get("goal_dimensions", [])}
    missing = set(dims) - covered
    _require(not missing, f"release-criteria: required dimensions not covered by gates: {sorted(missing)}")

    decision = data.get("current_release_decision")
    _require(decision in {"not_release_ready", "released"}, f"release-criteria.current_release_decision: invalid {decision!r}")
    all_met = all(gate["current_status"] == "met" for gate in gates)
    if decision == "released":
        _require(all_met, "release-criteria: decision 'released' while gates are not met")
    else:
        _require(not all_met, "release-criteria: decision 'not_release_ready' while all gates are met; update decision")
    return data


def validate_markdown_links(root: Path) -> None:
    paths = [root / "README.md", root / "AGENTS.md"] + sorted((root / "coordination").rglob("*.md"))
    link_re = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for path in paths:
        if not path.is_file():
            raise CoordinationError(f"markdown link check: missing document {path}")
        raw = path.read_text(encoding="utf-8")
        # Ignore fenced code blocks so example commands do not look like links.
        text = re.sub(r"```.*?```", "", raw, flags=re.S)
        for match in link_re.finditer(text):
            target_raw = match.group(1).strip()
            if target_raw.startswith("<") and target_raw.endswith(">"):
                target_raw = target_raw[1:-1].strip()
            if target_raw.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_part = target_raw.split("#", 1)[0].strip()
            if not target_part:
                continue
            target = (path.parent / target_part).resolve()
            try:
                target.relative_to(root.resolve())
            except ValueError as exc:
                raise CoordinationError(f"markdown link escapes repository in {path}: {target_raw!r}") from exc
            _require(target.exists(), f"broken relative link in {path.relative_to(root)}: {target_raw!r}")


def _scan_banned_metric_keys(obj: Any, where: str, errors: list[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in BANNED_METRIC_KEYS:
                errors.append(f"{where}: banned duplicated-metric key {key!r}")
            _scan_banned_metric_keys(value, f"{where}.{key}", errors)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            _scan_banned_metric_keys(value, f"{where}[{i}]", errors)


def validate_no_duplicated_metrics(root: Path) -> None:
    errors: list[str] = []
    for path in sorted((root / "coordination").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        _scan_banned_metric_keys(data, path.relative_to(root).as_posix(), errors)
    _require(not errors, "; ".join(errors))


def validate_orchestration_config(root: Path) -> None:
    path = root / "coordination" / "orchestration.json"
    _require(path.is_file(), "orchestration config missing")
    data = json.loads(path.read_text(encoding="utf-8"))
    _require(data.get("schema") == SCHEMA, "orchestration config schema must be 1")
    _require(data.get("type") == "orchestration_config", "orchestration config type mismatch")
    _require(isinstance(data.get("config_version"), int) and data["config_version"] >= 1, "orchestration config_version invalid")
    _require_nonempty_str(data.get("orchestrator_version"), "orchestration orchestrator_version")
    bounds = data.get("bounds")
    _require(isinstance(bounds, dict), "orchestration bounds missing")
    for key in ("default_timeout_s", "max_timeout_s", "max_total_duration_s"):
        val = bounds.get(key)
        _require(isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0, f"orchestration bounds.{key} invalid")
    _require(bounds["max_timeout_s"] >= bounds["default_timeout_s"], "orchestration max_timeout_s < default_timeout_s")
    _require(isinstance(bounds.get("max_output_bytes"), int) and bounds["max_output_bytes"] > 0, "orchestration max_output_bytes invalid")
    scratch = data.get("scratch")
    _require(isinstance(scratch, dict), "orchestration scratch missing")
    _require_nonempty_str(scratch.get("default_root"), "orchestration scratch.default_root")
    default_root = Path(scratch["default_root"])
    _require(not default_root.is_absolute(), "orchestration scratch.default_root must be checkout-relative")
    _require(".." not in default_root.parts, "orchestration scratch.default_root must not escape checkout")
    _require(
        default_root.parts[:2] == (".bloodos", "work"),
        "orchestration scratch.default_root must be under checkout .bloodos/work",
    )
    boot = data.get("boot_artifacts")
    _require(isinstance(boot, dict), "orchestration boot_artifacts missing")
    _require_nonempty_str(boot.get("out_dir"), "orchestration boot_artifacts.out_dir")
    _require_nonempty_str(boot.get("scope"), "orchestration boot_artifacts.scope")
    def validate_pin_file(spec: dict, where: str) -> None:
        if "expected_pin_file" in spec:
            pin = spec["expected_pin_file"]
            _require(isinstance(pin, str) and bool(pin.strip()), f"{where}.expected_pin_file invalid")
            _safe_relative_path(root, pin, f"{where}.expected_pin_file")

    def validate_manifest_spec(spec: object, where: str) -> None:
        _require(isinstance(spec, dict), f"{where}: expected object")
        manifest = spec.get("manifest")
        _require(
            isinstance(manifest, str) and manifest and manifest not in {".", ".."} and "/" not in manifest and "\\" not in manifest,
            f"{where}.manifest must be a safe filename",
        )
        _require(isinstance(spec.get("manifest_sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", spec["manifest_sha256"]), f"{where}.manifest_sha256 invalid")
        boot_files = spec.get("files")
        _require(isinstance(boot_files, dict) and bool(boot_files), f"{where}.files must be nonempty")
        for name, digest in boot_files.items():
            _require(isinstance(name, str) and name and name not in {".", ".."} and "/" not in name and "\\" not in name, f"{where} file name invalid: {name!r}")
            _require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), f"{where} file digest invalid: {name!r}")
    validate_manifest_spec(boot, "orchestration.boot_artifacts")
    validate_pin_file(boot, "orchestration.boot_artifacts")
    boot_files = boot["files"]
    _require(boot["manifest"] not in boot_files, "orchestration boot manifest collides with file")
    reserved_boot_names = set(boot_files) | {boot["manifest"]}
    archives = boot.get("archives", {})
    _require(isinstance(archives, dict), "orchestration boot_artifacts.archives must be object")
    for arch_name, arch_spec in archives.items():
        _require(isinstance(arch_name, str) and arch_name and arch_name not in {".", ".."} and "/" not in arch_name and "\\" not in arch_name, f"orchestration boot archive name invalid: {arch_name!r}")
        _require(arch_name not in reserved_boot_names, f"orchestration boot archive collides: {arch_name!r}")
        validate_manifest_spec(arch_spec, f"orchestration.boot_artifacts.archives[{arch_name!r}]")
        validate_pin_file(arch_spec, f"orchestration.boot_artifacts.archives[{arch_name!r}]")
        _require(arch_spec["manifest"] not in arch_spec["files"], f"orchestration boot archive {arch_name!r} manifest collides")
        reserved_boot_names.add(arch_name)
    if "current" in boot:
        current = boot["current"]
        _require(isinstance(current, dict), "orchestration boot_artifacts.current expected object")
        validate_manifest_spec(current, "orchestration.boot_artifacts.current")
        validate_pin_file(current, "orchestration.boot_artifacts.current")
        cur_dir = current.get("dir")
        _require(isinstance(cur_dir, str) and cur_dir and cur_dir not in {".", ".."} and "/" not in cur_dir and "\\" not in cur_dir, "orchestration boot_artifacts.current.dir invalid")
        _require(cur_dir not in reserved_boot_names, f"orchestration boot current dir collides: {cur_dir!r}")
        _require(current["manifest"] not in current["files"], "orchestration boot current manifest collides")
    role_specs: list[tuple[str, dict[str, Any]]] = [("preserved_v2_archive", boot)]
    role_specs.extend((f"archive:{name}", spec) for name, spec in sorted(archives.items()))
    if "current" in boot:
        role_specs.append((f"current:{boot['current'].get('dir', '?')}", boot["current"]))
    seen_manifests: dict[str, str] = {}
    seen_pins: dict[str, str] = {}
    seen_digests: dict[str, tuple[str, str]] = {}
    for role, role_spec in role_specs:
        manifest_hash = role_spec["manifest_sha256"]
        _require(
            manifest_hash not in seen_manifests,
            f"orchestration boot role pin collision manifest: {role} matches {seen_manifests.get(manifest_hash)}",
        )
        seen_manifests[manifest_hash] = role
        pin = role_spec.get("expected_pin_file")
        if isinstance(pin, str):
            normalized_pin = os.path.normpath(pin)
            _require(
                normalized_pin not in seen_pins,
                f"orchestration boot role pin collision expected_pin_file: {role} matches {seen_pins.get(normalized_pin)}",
            )
            seen_pins[normalized_pin] = role
        for fname, digest in role_spec["files"].items():
            _require(
                digest not in seen_digests,
                f"orchestration boot role pin collision artifact: {role}/{fname} matches {seen_digests.get(digest)}",
            )
            seen_digests[digest] = (role, fname)
    suites = data.get("suites")
    _require(isinstance(suites, list) and bool(suites), "orchestration suites expected nonempty list")
    ids: set[str] = set()
    kind_allowed = {"isolated_copy_commands", "boot_artifact_integrity"}
    for i, suite in enumerate(suites):
        where = f"orchestration.suites[{i}]"
        _require(isinstance(suite, dict), f"{where}: expected object")
        sid = suite.get("id")
        _require(isinstance(sid, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]*", sid) is not None, f"{where}.id invalid")
        _require(sid not in ids, f"{where}: duplicate id {sid!r}")
        ids.add(sid)
        _require_nonempty_str(suite.get("title"), f"{where}.title")
        _require(suite.get("kind") in kind_allowed, f"{where}.kind invalid")
        _require(isinstance(suite.get("default_enabled"), bool), f"{where}.default_enabled must be bool")
        if "scope" in suite:
            _require_nonempty_str(suite["scope"], f"{where}.scope")
        for key in ("required_prerequisites", "optional_prerequisites", "preserve_paths", "setup_dirs", "prepend_path"):
            vals = suite.get(key, [])
            _require(isinstance(vals, list) and all(isinstance(x, str) and x for x in vals), f"{where}.{key} invalid")
        for prereq in list(suite.get("required_prerequisites", [])) + list(suite.get("optional_prerequisites", [])):
            if prereq.startswith("tool:"):
                _require(len(prereq) > 5, f"{where}: invalid tool prerequisite {prereq!r}")
            elif prereq.startswith("path:"):
                _safe_relative_path(root, prereq.split(":", 1)[1], f"{where} prerequisite")
            elif prereq.startswith("hydrated:"):
                rel = prereq.split(":", 1)[1]
                _require(bool(rel.strip()), f"{where}: invalid hydrated prerequisite {prereq!r}")
                _safe_relative_path(root, rel, f"{where} hydrated prerequisite")
            else:
                _require(prereq in {"blood", "llvm-bin"}, f"{where}: unsupported prerequisite {prereq!r}")
        env = suite.get("env", {})
        _require(isinstance(env, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()), f"{where}.env must be strings")
        preserve_paths = suite.get("preserve_paths", [])
        private_names = {".bloodos", ".work", ".git"}
        for rel in preserve_paths:
            _require(
                not any(part in private_names for part in Path(rel).parts),
                f"{where}.preserve_paths private path rejected: {rel!r}",
            )
            _safe_relative_path(root, rel, f"{where}.preserve_paths")
        copies = suite.get("copies", [])
        for rel in copies:
            _require(isinstance(rel, str), f"{where}.copies invalid")
            _require(rel.strip() not in {"", ".", "./"}, f"{where}.copies recursive root copy rejected: {rel!r}")
            _require(
                not any(part in private_names for part in Path(rel).parts),
                f"{where}.copies private/recursive copy rejected: {rel!r}",
            )
            _require(_safe_relative_path(root, rel, f"{where}.copies").exists(), f"{where}.copies source missing: {rel!r}")
            if suite.get("kind") == "isolated_copy_commands":
                _require(
                    any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in preserve_paths),
                    f"{where}.copies not covered by preserve_paths: {rel!r}",
                )
        timeout_s = suite.get("timeout_s", bounds["default_timeout_s"])
        _require(isinstance(timeout_s, (int, float)) and timeout_s > 0 and timeout_s <= bounds["max_timeout_s"], f"{where}.timeout_s invalid")
        if suite["kind"] == "isolated_copy_commands":
            _require(isinstance(suite.get("copies"), list) and bool(suite["copies"]), f"{where}: copies required")
            _require_nonempty_str(suite.get("workdir"), f"{where}.workdir")
            steps = suite.get("steps")
            _require(isinstance(steps, list) and bool(steps), f"{where}.steps expected nonempty list")
            for j, step in enumerate(steps):
                _require(isinstance(step, dict), f"{where}.steps[{j}]: expected object")
                _require_nonempty_str(step.get("name"), f"{where}.steps[{j}].name")
                argv = step.get("argv")
                _require(isinstance(argv, list) and bool(argv) and all(isinstance(x, str) for x in argv), f"{where}.steps[{j}].argv invalid")
    profiles = data.get("input_profiles")
    if profiles is not None:
        _require(isinstance(profiles, dict), "orchestration.input_profiles must be object")
        for pname, hydration in (("public_checkout", "absent"), ("hydrated_inputs", "complete")):
            spec = profiles.get(pname)
            _require(isinstance(spec, dict), f"orchestration.input_profiles.{pname} missing")
            _require_nonempty_str(spec.get("description"), f"orchestration.input_profiles.{pname}.description")
            _require(spec.get("hydration") == hydration, f"orchestration.input_profiles.{pname}.hydration must be {hydration!r}")
    # Boot artifact pins are validated structurally here; runtime suite fails closed on mismatch.


def validate_repository_all(root: Path | str = None) -> list[str]:
    root_path = Path(root).resolve() if root is not None else Path(__file__).resolve().parents[2]
    errors: list[str] = []
    try:
        validate_manifest(root_path)
        root_causes = validate_root_causes(root_path)
        root_cause_ids = {entry["id"] for entry in root_causes["entries"]}
        graph = validate_dependency_graph(root_path, root_cause_ids)
        node_ids = {node["id"] for node in graph["nodes"]}
        validate_repositories(root_path)
        validate_status(root_path, node_ids, root_cause_ids)
        validate_temporary_dependencies(root_path, root_cause_ids)
        validate_release_criteria(root_path, root_cause_ids)
        validate_no_duplicated_metrics(root_path)
        validate_orchestration_config(root_path)
        validate_markdown_links(root_path)
    except CoordinationError as exc:
        errors.append(str(exc))
    return errors


def validate_repository(root: Path | str = None) -> None:
    errors = validate_repository_all(root)
    if errors:
        raise CoordinationError("; ".join(errors))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2], help="repository root")
    parser.add_argument("--json", action="store_true", help="print machine-readable validation result")
    args = parser.parse_args(argv)
    errors = validate_repository_all(args.root)
    if args.json:
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2, sort_keys=True))
    elif errors:
        print("coordination validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
    else:
        print("coordination validation OK")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
