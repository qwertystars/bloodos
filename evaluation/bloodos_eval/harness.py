"""Harness registry, external command protocol, and token/call normalization."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import HARNESS_PROTOCOL_VERSION
from .util import EvalError, read_json


DEFAULT_HARNESSES: Dict[str, Dict[str, Any]] = {
    "mock-scripted": {
        "schema_version": 1,
        "kind": "scripted",
        "enabled": True,
        "label": "Deterministic scripted mock harness (framework validation only; NOT a real model)",
        "model": "mock-deterministic-v1",
        "evidence_scope": "mock",
    },
    "external-template": {
        "schema_version": 1,
        "kind": "external_command",
        "enabled": False,
        "label": "External multi-model harness template (configure before use)",
        "model": "configure-me",
        "evidence_scope": "external-model",
        "argv": ["echo", "configure Argv in harnesses.json with {prompt_file}, {workdir}, {result_file}, {model}"],
        "env_inherit": [],
        "extra_binds": [],
        "timeout_s": 120.0,
        "protocol": {
            "prompt_file": "{prompt_file} inside sandbox (workdir/.prompt.md)",
            "result_file": "{result_file} inside sandbox JSON with usage and calls",
            "required_result_fields": ["schema_version", "completed_claim", "usage", "calls"],
            "note": "Provider keys may be named in env_inherit; values are never written to results.",
        },
    },
    "human-manual": {
        "schema_version": 1,
        "kind": "human",
        "enabled": False,
        "label": "Human operator protocol (use human-packet / human-ingest commands)",
        "model": "human-person",
        "evidence_scope": "human",
    },
}


def load_harnesses(config_dir: Path | str, override_path: Optional[Path | str] = None) -> Dict[str, Dict[str, Any]]:
    path = Path(config_dir) / "harnesses.json"
    if path.exists():
        data = read_json(path)
        harnesses = dict(DEFAULT_HARNESSES)
        harnesses.update(data.get("harnesses", {}))
    else:
        harnesses = dict(DEFAULT_HARNESSES)
    if override_path:
        override = read_json(override_path)
        harnesses.update(override.get("harnesses", override))
    for hid, spec in harnesses.items():
        spec.setdefault("id", hid)
        if spec.get("kind") not in {"scripted", "external_command", "human"}:
            raise EvalError(f"harness {hid!r} has unknown kind {spec.get('kind')!r}")
    return harnesses


def validate_harness_selection(harnesses: Dict[str, Dict[str, Any]], harness_ids: List[str]) -> List[Dict[str, Any]]:
    selected: List[Dict[str, Any]] = []
    for hid in harness_ids:
        if hid not in harnesses:
            raise EvalError(f"unknown harness id {hid!r}; known: {sorted(harnesses)}")
        spec = harnesses[hid]
        selected.append(
            {
                "id": hid,
                "kind": spec["kind"],
                "enabled": bool(spec.get("enabled", True)),
                "label": spec.get("label", hid),
                "model": spec.get("model"),
                "evidence_scope": spec.get("evidence_scope", spec["kind"]),
                "protocol_version": HARNESS_PROTOCOL_VERSION,
            }
        )
    if not selected:
        raise EvalError("at least one harness must be selected")
    return selected


def normalize_harness_result(raw: Dict[str, Any], spec: Dict[str, Any], *, source: str = "result_file") -> Dict[str, Any]:
    """Parse provider/harness result without inventing zeros for missing usage."""

    def as_int_or_none(value: Any) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value if value >= 0 else None
        if isinstance(value, float) and value.is_integer() and value >= 0:
            return int(value)
        return None

    usage = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
    calls = raw.get("calls") if isinstance(raw.get("calls"), dict) else {}
    human = raw.get("human") if isinstance(raw.get("human"), dict) else {}
    tokens_in = as_int_or_none(usage.get("input_tokens"))
    tokens_out = as_int_or_none(usage.get("output_tokens"))
    tokens_total = as_int_or_none(usage.get("total_tokens"))
    if tokens_total is None and tokens_in is not None and tokens_out is not None:
        tokens_total = tokens_in + tokens_out
    model_calls = as_int_or_none(calls.get("model"))
    tool_calls = as_int_or_none(calls.get("tool"))
    calls_total = as_int_or_none(calls.get("total"))
    if calls_total is None and model_calls is not None and tool_calls is not None:
        calls_total = model_calls + tool_calls
    minutes = human.get("minutes")
    if not isinstance(minutes, (int, float)) or isinstance(minutes, bool):
        minutes = None
    missing_fields: List[str] = []
    for key, value in [
        ("usage.input_tokens", tokens_in),
        ("usage.output_tokens", tokens_out),
        ("usage.total_tokens", tokens_total),
        ("calls.model", model_calls),
        ("calls.tool", tool_calls),
        ("calls.total", calls_total),
    ]:
        if value is None:
            missing_fields.append(key)
    perms = raw.get("permission_failures")
    if not isinstance(perms, list):
        perms = []
    return {
        "present": True,
        "source": source,
        "schema_version": raw.get("schema_version"),
        "completed_claim": bool(raw.get("completed_claim")) if isinstance(raw.get("completed_claim"), bool) else None,
        "summary": str(raw.get("summary", ""))[:1000],
        "model": raw.get("model") or spec.get("model"),
        "harness_id": raw.get("harness_id") or spec.get("id"),
        "evidence_scope": raw.get("evidence_scope") or spec.get("evidence_scope"),
        "usage": {
            "input_tokens": tokens_in,
            "output_tokens": tokens_out,
            "total_tokens": tokens_total,
        },
        "calls": {
            "model": model_calls,
            "tool": tool_calls,
            "total": calls_total,
            "orchestration_calls": as_int_or_none(calls.get("orchestration")),
        },
        "human": {"minutes": float(minutes) if minutes is not None else None, "completed": human.get("completed")},
        "permission_failures": perms[:20],
        "missing_accounting_fields": missing_fields,
    }


def missing_harness_result(spec: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "present": False,
        "source": "missing",
        "reason": reason,
        "schema_version": None,
        "completed_claim": None,
        "summary": "",
        "model": spec.get("model"),
        "harness_id": spec.get("id"),
        "evidence_scope": spec.get("evidence_scope"),
        "usage": {"input_tokens": None, "output_tokens": None, "total_tokens": None},
        "calls": {"model": None, "tool": None, "total": None, "orchestration_calls": None},
        "human": {"minutes": None, "completed": None},
        "permission_failures": [],
        "missing_accounting_fields": [
            "usage.input_tokens",
            "usage.output_tokens",
            "usage.total_tokens",
            "calls.model",
            "calls.tool",
            "calls.total",
        ],
    }
