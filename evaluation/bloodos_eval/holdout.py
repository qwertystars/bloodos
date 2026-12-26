"""Seeded workload instance generation and keyed random holdout split.

The split is keyed HMAC-SHA256 over (family, variant index), sorted per family,
with a stratified holdout count. The holdout key is never written into run
artifacts; only a fingerprint and sealing label are recorded. The default local
key is deliberately labelled unsealed so a dev run cannot masquerade as a sealed
holdout campaign.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .util import EvalError, sha256_json, sha256_text

DEFAULT_UNSEALED_KEY = "local-dev-unsealed-do-not-treat-as-sealed"


@dataclass(frozen=True)
class Instance:
    family: str
    index: int
    instance_id: str
    split: str
    params: Dict[str, Any]
    params_hash: str

    def canonical(self) -> Dict[str, Any]:
        return {
            "family": self.family,
            "index": self.index,
            "instance_id": self.instance_id,
            "split": self.split,
            "params": self.params,
            "params_hash": self.params_hash,
        }


def load_holdout_config(config_dir: Path | str) -> Dict[str, Any]:
    path = Path(config_dir) / "holdout.json"
    cfg = json.loads(path.read_text(encoding="utf-8"))
    cfg.setdefault("split_fraction", 0.25)
    cfg.setdefault("algorithm", "hmac-sha256-v1")
    return cfg


def resolve_key(
    *,
    config_dir: Path | str,
    explicit_key: Optional[str] = None,
    key_file: Optional[str] = None,
) -> Dict[str, Any]:
    cfg = load_holdout_config(config_dir)
    source = "default_unsealed"
    key = cfg.get("default_key", DEFAULT_UNSEALED_KEY)
    if key_file:
        key = Path(key_file).read_text(encoding="utf-8").strip()
        source = "key_file"
    if explicit_key is not None:
        key = explicit_key
        source = "argument"
    env_key = os.environ.get("BLOOD_EVAL_HOLDOUT_KEY")
    if env_key and explicit_key is None and not key_file:
        key = env_key
        source = "environment"
    sealed = bool(key and key != DEFAULT_UNSEALED_KEY and source != "default_unsealed")
    fingerprint = sha256_text("bloodos-eval-holdout-v1:" + key)[:16]
    return {
        "_key": key,
        "key_present": bool(key),
        "key_fingerprint": fingerprint,
        "sealed": sealed,
        "source": source,
        "split_fraction": float(cfg.get("split_fraction", 0.25)),
        "algorithm": cfg.get("algorithm", "hmac-sha256-v1"),
        "warning": None if sealed else "Holdout split uses a local unsealed key; do not present dev/holdout separation as secret.",
    }


def public_key_info(info: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in info.items() if not k.startswith("_")}


def _digest(key: str, family: str, index: int) -> str:
    return hmac.new(key.encode("utf-8"), f"{family}:{index:02d}".encode("utf-8"), hashlib.sha256).hexdigest()


def assign_splits(family: str, variant_count: int, key: str, split_fraction: float = 0.25) -> Dict[int, str]:
    if variant_count < 1:
        raise EvalError(f"variant_count must be >= 1 for {family}")
    order = sorted(range(variant_count), key=lambda i: (_digest(key, family, i), i))
    if variant_count == 1:
        holdout_n = 0
    else:
        holdout_n = int(round(variant_count * split_fraction))
        # Ensure both sides are non-empty for pools of size >= 2 and make holdout
        # non-empty at the configured fraction for typical pools.
        if holdout_n < 1 and split_fraction > 0:
            holdout_n = 1
        if holdout_n >= variant_count:
            holdout_n = variant_count - 1
    holdout_indices = set(order[:holdout_n])
    return {i: ("holdout" if i in holdout_indices else "dev") for i in range(variant_count)}


def _rng_for(seed: str, instance_id: str) -> random.Random:
    digest = hashlib.sha256(f"{seed}:{instance_id}".encode("utf-8")).hexdigest()
    return random.Random(int(digest[:16], 16))


def generate_params(family_spec: Any, instance_id: str, index: int, seed: str) -> Dict[str, Any]:
    rng = _rng_for(seed, instance_id)
    params = family_spec.params_fn(rng, index)
    if not isinstance(params, dict):
        raise EvalError(f"params_fn for {family_spec.id} did not return a dict")
    return params


def build_instances(
    registry: Dict[str, Any],
    *,
    families: Optional[Iterable[str]] = None,
    split: str = "dev",
    seed: str = "20261226",
    config_dir: Path | str = "config",
    holdout_key_info: Optional[Dict[str, Any]] = None,
    max_per_family: Optional[int] = None,
) -> List[Instance]:
    if split not in {"dev", "holdout", "all"}:
        raise EvalError(f"unknown split: {split}")
    key_info = holdout_key_info or resolve_key(config_dir=config_dir)
    if split == "holdout" and not key_info.get("key_present", True):
        raise EvalError("holdout split requires a key")
    # Resolve key internally when key info only has fingerprint? build_plan passes
    # the key separately via resolve in callers; for safety we require callers to
    # pass key info containing a private _key for splitting (stripped from outputs).
    key = key_info.get("_key")
    if key is None:
        raise EvalError("internal holdout key missing; use resolve_key and pass private key info")
    family_ids = list(families) if families is not None else sorted(registry)
    unknown = [f for f in family_ids if f not in registry]
    if unknown:
        raise EvalError(f"unknown workload families: {unknown}")
    instances: List[Instance] = []
    for family in family_ids:
        fam = registry[family]
        assignments = assign_splits(family, fam.variant_count, key, key_info.get("split_fraction", 0.25))
        picked: List[int] = []
        for i in range(fam.variant_count):
            assigned = assignments[i]
            if split == "all" or assigned == split:
                picked.append(i)
        if max_per_family is not None:
            # Pick deterministically in keyed order for dev/holdout to avoid
            # leaking holdout ordering; for all, use keyed order per side.
            picked = sorted(picked, key=lambda i: (_digest(key, family, i), i))[:max_per_family]
        for i in sorted(picked):
            instance_id = f"{family}-{i:02d}"
            params = generate_params(fam, instance_id, i, seed)
            params_hash = sha256_json(params)
            instances.append(
                Instance(
                    family=family,
                    index=i,
                    instance_id=instance_id,
                    split=assignments[i] if split == "all" else split,
                    params=params,
                    params_hash=params_hash,
                )
            )
    return instances


def suite_descriptor(registry: Dict[str, Any], families: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    family_ids = sorted(families) if families is not None else sorted(registry)
    descriptor = {
        "suite_version": 1,
        "families": {
            fid: {
                "title": registry[fid].title,
                "dimensions": list(registry[fid].dimensions),
                "risk": registry[fid].risk,
                "kind": registry[fid].kind,
                "variant_count": registry[fid].variant_count,
                "requires_capabilities": list(registry[fid].requires_capabilities),
                "scored": registry[fid].scored,
            }
            for fid in family_ids
        },
    }
    descriptor["suite_sha256"] = sha256_json(descriptor)
    return descriptor
