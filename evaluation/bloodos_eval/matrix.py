"""Controlled campaign planning: instance generation, seeded order, validation."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, PLAN_SCHEMA_VERSION
from .util import utc_now
from .adapters import load_adapter, load_target_specs
from .workloads import FAMILIES
from .harness import load_harnesses, validate_harness_selection
from .holdout import build_instances, public_key_info, resolve_key, suite_descriptor
from .util import EvalError, canonical_json, read_json, sha256_json, sha256_text


def _plan_core(plan: Dict[str, Any]) -> Dict[str, Any]:
    drop = {"created_utc", "plan_core_sha256", "generated_by"}
    return {k: v for k, v in plan.items() if k not in drop}


def plan_core_sha256(plan: Dict[str, Any]) -> str:
    return sha256_json(_plan_core(plan))


def _shuffle_for(items: List[Any], seed_material: str) -> List[Any]:
    out = list(items)
    rng = random.Random(int(hashlib.sha256(seed_material.encode("utf-8")).hexdigest()[:16], 16))
    rng.shuffle(out)
    return out


def compute_instance_set_sha256(plan: Dict[str, Any]) -> str:
    basis = {
        "suite_sha256": plan["suite"]["suite_sha256"],
        "profile": plan["profile"],
        "repeats": plan["repeats"],
        "harnesses": list(plan["harnesses"]),
        "instances": sorted(
            [
                {
                    "instance_id": i["instance_id"],
                    "family": i["family"],
                    "split": i["split"],
                    "params_hash": i["params_hash"],
                }
                for i in plan["instances"]
            ],
            key=lambda x: x["instance_id"],
        ),
    }
    return sha256_json(basis)


def target_summary(adapter: Any) -> Dict[str, Any]:
    return {
        "id": adapter.target_id,
        "kind": adapter.kind,
        "label": adapter.label,
        "description": adapter.spec.get("description"),
        "evidence_scope": adapter.evidence_scope,
        "is_available": adapter.is_available(),
        "unavailable_reason": adapter.unavailable_reason(),
        "sandbox_mode": adapter.sandbox_mode,
        "capabilities": adapter.capabilities(),
        "requires_for_activation": adapter.spec.get("requires_for_activation", []),
        "os_boot_measured": bool(adapter.spec.get("knobs", {}).get("boot_measurement", False)),
    }


def build_plan(
    *,
    config_dir: Path,
    target_ids: List[str],
    split: str = "dev",
    seed: str = "20261226",
    profile_name: str = "standard",
    families: Optional[List[str]] = None,
    max_per_family: Optional[int] = None,
    repeats: Optional[int] = None,
    harness_ids: Optional[List[str]] = None,
    holdout_key_info: Optional[Dict[str, Any]] = None,
    sandbox_requested: str = "auto",
    harness_override_path: Optional[str] = None,
) -> Dict[str, Any]:
    config_dir = Path(config_dir)
    profiles = read_json(config_dir / "profiles.json")["profiles"]
    if profile_name not in profiles:
        raise EvalError(f"unknown profile {profile_name!r}; known: {sorted(profiles)}")
    profile_cfg = profiles[profile_name]
    if repeats is None:
        repeats = int(profile_cfg.get("default_repeats", 1))
    if max_per_family is None:
        max_per_family = profile_cfg.get("default_max_per_family")
    if repeats < 1:
        raise EvalError("repeats must be >= 1")
    harnesses = load_harnesses(config_dir, harness_override_path)
    harness_ids = list(harness_ids or ["mock-scripted"])
    selected_harnesses = validate_harness_selection(harnesses, harness_ids)
    specs = load_target_specs(config_dir)
    unknown_targets = [t for t in target_ids if t not in specs]
    if unknown_targets:
        raise EvalError(f"unknown target ids: {unknown_targets}")
    if not target_ids:
        raise EvalError("at least one target is required")
    adapters = [load_adapter(config_dir, tid, sandbox_requested=sandbox_requested) for tid in target_ids]
    if holdout_key_info is None:
        holdout_key_info = resolve_key(config_dir=config_dir)
    if "_key" not in holdout_key_info:
        raise EvalError("internal error: holdout key info must include private _key")
    instances = build_instances(
        FAMILIES,
        families=families,
        split=split,
        seed=seed,
        config_dir=config_dir,
        holdout_key_info=holdout_key_info,
        max_per_family=max_per_family,
    )
    if not instances:
        raise EvalError("plan has zero workload instances")
    suite = suite_descriptor(FAMILIES, families)
    instance_rows = [
        {
            "family": inst.family,
            "index": inst.index,
            "instance_id": inst.instance_id,
            "split": inst.split,
            "params": inst.params,
            "params_hash": inst.params_hash,
        }
        for inst in instances
    ]
    combos: List[Dict[str, Any]] = []
    for inst in instances:
        if FAMILIES[inst.family].kind == "agent":
            for hid in harness_ids:
                combos.append({"instance_id": inst.instance_id, "harness_id": hid})
        else:
            combos.append({"instance_id": inst.instance_id, "harness_id": None})
    order: List[Dict[str, Any]] = []
    target_order_by_repeat: Dict[str, List[str]] = {}
    for rep in range(repeats):
        # Balanced seeded shuffle per repeat; target order alternates per repeat
        # and each repeat executes each workload combo across targets adjacently.
        shuffled_combos = _shuffle_for(combos, f"{seed}:repeat:{rep}:combos")
        shuffled_targets = _shuffle_for(target_ids, f"{seed}:repeat:{rep}:targets")
        target_order_by_repeat[str(rep)] = list(shuffled_targets)
        for combo in shuffled_combos:
            for tid in shuffled_targets:
                order.append(
                    {
                        "target_id": tid,
                        "instance_id": combo["instance_id"],
                        "harness_id": combo["harness_id"],
                        "repeat": rep,
                    }
                )
    plan: Dict[str, Any] = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "created_utc": utc_now(),
        "generated_by": "bloodos_eval.matrix.build_plan",
        "campaign_seed": seed,
        "profile": profile_name,
        "profile_config": profile_cfg,
        "split": split,
        "repeats": repeats,
        "max_per_family": max_per_family,
        "families": sorted(families) if families is not None else sorted(FAMILIES),
        "harnesses": harness_ids,
        "harness_specs": selected_harnesses,
        "targets": [target_summary(a) for a in adapters],
        "targets_order": list(target_ids),
        "holdout": public_key_info(holdout_key_info),
        "suite": suite,
        "instances": instance_rows,
        "order_policy": "per-repeat seeded shuffle of workload combos; paired target execution with seeded target order per repeat",
        "target_order_by_repeat": target_order_by_repeat,
        "order": order,
        "gaps_declared_at_plan": [],
    }
    plan["instance_set_sha256"] = compute_instance_set_sha256(plan)
    gaps: List[str] = []
    unavailable = [a.target_id for a in adapters if not a.is_available()]
    if unavailable:
        gaps.append(f"Targets declared but unavailable (no executable adapter yet): {', '.join(unavailable)}")
    if not holdout_key_info.get("sealed"):
        gaps.append("Holdout key is unsealed (local default); holdout separation is reproducible but not secret.")
    if split != "holdout":
        gaps.append(f"Plan selects split={split!r}; holdout split is not executed by this plan.")
    if any(h["kind"] == "human" for h in selected_harnesses):
        gaps.append("Human harness selected; automated run skips human tasks and requires human-packet/human-ingest.")
    if any(h["kind"] == "external_command" for h in selected_harnesses):
        gaps.append("External harness selected; verify provider credentials and command protocol before use.")
    plan["gaps_declared_at_plan"] = gaps
    plan["plan_core_sha256"] = plan_core_sha256(plan)
    return plan


def validate_plan(plan: Dict[str, Any], *, config_dir: Optional[Path] = None) -> bool:
    if not isinstance(plan, dict):
        raise EvalError("plan must be a JSON object")
    if plan.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise EvalError(f"unsupported plan schema version: {plan.get('schema_version')}")
    required = ["instances", "order", "suite", "profile", "repeats", "harnesses", "targets", "holdout"]
    for key in required:
        if key not in plan:
            raise EvalError(f"plan missing required key: {key}")
    seen = set()
    for inst in plan["instances"]:
        for k in ["family", "index", "instance_id", "split", "params", "params_hash"]:
            if k not in inst:
                raise EvalError(f"plan instance missing {k}: {inst.get('instance_id')}")
        if inst["family"] not in FAMILIES:
            raise EvalError(f"unknown family in plan: {inst['family']}")
        if inst["instance_id"] in seen:
            raise EvalError(f"duplicate instance id: {inst['instance_id']}")
        seen.add(inst["instance_id"])
        if sha256_json(inst["params"]) != inst["params_hash"]:
            raise EvalError(f"instance params hash mismatch: {inst['instance_id']}")
        if inst["split"] not in {"dev", "holdout", "all"}:
            raise EvalError(f"invalid split label: {inst['split']}")
    # Verify suite hash matches the family set declared.
    family_ids = sorted(plan["suite"].get("families", {}).keys())
    expected_suite = suite_descriptor(FAMILIES, family_ids)
    if expected_suite["suite_sha256"] != plan["suite"].get("suite_sha256"):
        raise EvalError("plan suite_sha256 does not match built-in workload families")
    if compute_instance_set_sha256(plan) != plan.get("instance_set_sha256"):
        raise EvalError("plan instance_set_sha256 mismatch")
    if plan_core_sha256(plan) != plan.get("plan_core_sha256"):
        raise EvalError("plan plan_core_sha256 mismatch")
    target_ids = {t["id"] for t in plan["targets"]}
    for entry in plan["order"]:
        for k in ["target_id", "instance_id", "harness_id", "repeat"]:
            if k not in entry:
                raise EvalError(f"plan order entry missing {k}")
        if entry["target_id"] not in target_ids:
            raise EvalError(f"order entry references unknown target: {entry['target_id']}")
        if entry["instance_id"] not in seen:
            raise EvalError(f"order entry references unknown instance: {entry['instance_id']}")
        if entry["harness_id"] is not None and entry["harness_id"] not in plan["harnesses"]:
            raise EvalError(f"order entry references unselected harness: {entry['harness_id']}")
        if not isinstance(entry["repeat"], int) or entry["repeat"] < 0 or entry["repeat"] >= plan["repeats"]:
            raise EvalError(f"invalid repeat in order entry: {entry['repeat']}")
    return True
