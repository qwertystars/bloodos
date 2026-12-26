"""Controlled paired comparison of two completed evaluation runs.

Comparison refuses to present non-matching suite/hardware/profile/scope runs as
controlled. Host-process baseline runs remain explicitly non-OS claims.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import RESULT_SCHEMA_VERSION
from .publicize import redact_obj, redact_text
from .util import utc_now
from .util import EvalError, median, read_json, read_jsonl, sha256_file, write_json


def load_run(run_dir: Path | str) -> Dict[str, Any]:
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise EvalError(f"run directory does not exist: {run_dir}")
    run_meta = read_json(run_dir / "run.json")
    plan = read_json(run_dir / "plan.json")
    results_path = run_dir / "results.jsonl"
    results = read_jsonl(results_path) if results_path.exists() else []
    groups: Dict[str, Dict[str, Any]] = {}
    for r in results:
        key = group_key(r)
        grp = groups.setdefault(key, {"key": key, "results": [], "target_id": r.get("target_id"), "harness_id": r.get("harness_selection"), "model": (r.get("agent") or {}).get("harness", {}).get("model") if r.get("agent") else None, "evidence_scope": (r.get("agent") or {}).get("harness", {}).get("evidence_scope") if r.get("agent") else None})
        grp["results"].append(r)
    return {"dir": str(run_dir), "run_meta": run_meta, "plan": plan, "results": results, "groups": groups}


def group_key(r: Dict[str, Any]) -> str:
    agent = r.get("agent") or {}
    hs = agent.get("harness") or {}
    hid = r.get("harness_selection") or "suite"
    model = hs.get("model") or "none"
    scope = hs.get("evidence_scope") or "suite"
    return f"{r.get('target_id')}::{hid}::{model}::{scope}"


def _target_desc(bundle: Dict[str, Any], target_id: Optional[str]) -> Optional[Dict[str, Any]]:
    for t in bundle["run_meta"].get("targets", []) or []:
        if t.get("target_id") == target_id:
            return t
    # run_meta may not have full descriptions; fall back to summary targets if present
    summary_path = Path(bundle["dir"]) / "summary.json"
    if summary_path.exists():
        s = read_json(summary_path)
        for t in s.get("targets", []) or []:
            if t.get("target_id") == target_id:
                return t
    return None


def _profile_id(bundle: Dict[str, Any], target_id: Optional[str]) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    desc = _target_desc(bundle, target_id)
    if desc:
        fp = desc.get("host_fingerprint") or {}
        if fp:
            return fp.get("hardware_profile_id"), fp.get("hardware_profile")
    # plan target summary has no fingerprint; try first result labels? otherwise unknown
    return None, None


def _pair_key(r: Dict[str, Any]) -> Tuple[str, int]:
    return (r.get("instance_id"), int(r.get("repeat", 0)))


def _metric_number(r: Dict[str, Any], key: str) -> Optional[float]:
    m = r.get("metrics") or {}
    v = m.get(key)
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    return None


def _agent_number(r: Dict[str, Any], key: str) -> Optional[float]:
    agent = r.get("agent") or {}
    if key == "verified_completion":
        v = agent.get("verified_completion")
        return float(v) if isinstance(v, (int, float)) else None
    if key == "tokens_total":
        v = (agent.get("tokens") or {}).get("total_tokens")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "tokens_input":
        v = (agent.get("tokens") or {}).get("input_tokens")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "tokens_output":
        v = (agent.get("tokens") or {}).get("output_tokens")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "calls_total":
        v = (agent.get("calls") or {}).get("total")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "calls_model":
        v = (agent.get("calls") or {}).get("model")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "calls_tool":
        v = (agent.get("calls") or {}).get("tool")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if key == "human_minutes":
        v = agent.get("human_minutes")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    return None


def _compare_single(
    *,
    left: Dict[str, Any],
    right: Dict[str, Any],
    left_group: Optional[str] = None,
    right_group: Optional[str] = None,
    allow_uncontrolled: bool = False,
) -> Dict[str, Any]:
    for side, bundle in [("left", left), ("right", right)]:
        if not bundle["results"]:
            raise EvalError(f"{side} run has no results: {bundle['dir']}")
    lgroups = sorted(left["groups"])
    rgroups = sorted(right["groups"])
    lkey = left_group or (lgroups[0] if len(lgroups) == 1 else None)
    rkey = right_group or (rgroups[0] if len(rgroups) == 1 else None)
    if lkey is None:
        raise EvalError(f"left run has multiple groups {lgroups}; specify --left-group")
    if rkey is None:
        raise EvalError(f"right run has multiple groups {rgroups}; specify --right-group")
    if lkey not in left["groups"]:
        raise EvalError(f"left group {lkey!r} not found; available: {lgroups}")
    if rkey not in right["groups"]:
        raise EvalError(f"right group {rkey!r} not found; available: {rgroups}")
    lrows = left["groups"][lkey]["results"]
    rrows = right["groups"][rkey]["results"]
    lplan = left["plan"]
    rplan = right["plan"]
    lmeta = left["run_meta"]
    rmeta = right["run_meta"]
    ltid = left["groups"][lkey]["target_id"]
    rtid = right["groups"][rkey]["target_id"]
    lprof_id, lprof = _profile_id(left, ltid)
    rprof_id, rprof = _profile_id(right, rtid)
    reasons: List[str] = []

    def require(cond: bool, reason: str) -> None:
        if not cond:
            reasons.append(reason)

    require(lplan.get("instance_set_sha256") == rplan.get("instance_set_sha256"), "instance_set_sha256_mismatch")
    require(lplan.get("suite", {}).get("suite_sha256") == rplan.get("suite", {}).get("suite_sha256"), "suite_sha256_mismatch")
    require(lplan.get("profile") == rplan.get("profile"), "profile_mismatch")
    require(lplan.get("repeats") == rplan.get("repeats"), "repeats_mismatch")
    require(lplan.get("split") == rplan.get("split"), "split_mismatch")
    require(lprof_id is not None and rprof_id is not None and lprof_id == rprof_id, "hardware_profile_mismatch_or_unknown")
    ls = left["groups"][lkey]["evidence_scope"]
    rs = right["groups"][rkey]["evidence_scope"]
    l_target_desc = _target_desc(left, ltid) or {}
    r_target_desc = _target_desc(right, rtid) or {}
    l_scope = l_target_desc.get("evidence_scope") or lmeta.get("labels", {}).get("evidence_scope")
    r_scope = r_target_desc.get("evidence_scope") or rmeta.get("labels", {}).get("evidence_scope")
    require(l_scope == r_scope, f"evidence_scope_mismatch:{l_scope}!={r_scope}")
    l_target_os = l_scope == "target-os-boot" and bool(l_target_desc.get("os_boot_measured"))
    r_target_os = r_scope == "target-os-boot" and bool(r_target_desc.get("os_boot_measured"))
    l_is_agent = any(r.get("agent") for r in lrows)
    r_is_agent = any(r.get("agent") for r in rrows)
    if l_is_agent and r_is_agent:
        l_mock = all(g["evidence_scope"] in {"mock", None} for g in [left["groups"][lkey]])
        r_mock = all(g["evidence_scope"] in {"mock", None} for g in [right["groups"][rkey]])
        if l_mock != r_mock:
            reasons.append("mock_vs_real_model_not_comparable")
    comparable = len(reasons) == 0
    if allow_uncontrolled and not comparable:
        # Still record original reasons; caller may render descriptive-only.
        pass
    controlled_os = comparable and l_target_os and r_target_os

    # Paired comparison.
    lpairs = {_pair_key(r): r for r in lrows}
    rpairs = {_pair_key(r): r for r in rrows}
    common_keys = sorted(set(lpairs) & set(rpairs))
    only_left = sorted(set(lpairs) - set(rpairs))
    only_right = sorted(set(rpairs) - set(lpairs))
    pairs: List[Dict[str, Any]] = []
    wins = losses = ties = skipped_pairs = 0
    for key in common_keys:
        lr, rr = lpairs[key], rpairs[key]
        lstat, rstat = lr.get("status"), rr.get("status")
        if lstat == "skipped" or rstat == "skipped":
            skipped_pairs += 1
            continue
        if not (lr.get("scored") and rr.get("scored")):
            skipped_pairs += 1
            continue
        lpass, rpass = lstat == "pass", rstat == "pass"
        if lpass and not rpass:
            outcome = "left_win"
            wins += 1
        elif rpass and not lpass:
            outcome = "right_win"
            losses += 1
        else:
            outcome = "tie"
            ties += 1
        pairs.append(
            {
                "instance_id": key[0],
                "repeat": key[1],
                "family": lr.get("family"),
                "left_status": lstat,
                "right_status": rstat,
                "outcome": outcome,
            }
        )
    n_pairs = len(pairs)
    l_pass_rate = round(sum(1 for p in pairs if p["left_status"] == "pass") / n_pairs, 4) if n_pairs else None
    r_pass_rate = round(sum(1 for p in pairs if p["right_status"] == "pass") / n_pairs, 4) if n_pairs else None
    dim_keys = sorted({d for r in lrows + rrows for d in (r.get("dimension_scores") or {})})
    dim_deltas: Dict[str, Any] = {}
    for dim in dim_keys:
        lv, rv = [], []
        for key in common_keys:
            lr, rr = lpairs[key], rpairs[key]
            if lr.get("status") == "skipped" or rr.get("status") == "skipped":
                continue
            ls = (lr.get("dimension_scores") or {}).get(dim)
            rs = (rr.get("dimension_scores") or {}).get(dim)
            if isinstance(ls, (int, float)) and isinstance(rs, (int, float)):
                lv.append(float(ls)); rv.append(float(rs))
        if lv:
            lm = sum(lv) / len(lv); rm = sum(rv) / len(rv)
            dim_deltas[dim] = {"n_pairs": len(lv), "left_mean": round(lm, 4), "right_mean": round(rm, 4), "left_minus_right": round(lm - rm, 4)}
    metric_keys = [
        "process_wall_s", "cpu_s", "wall_s", "process_maxrss_kb", "write_mb_s", "read_mb_s",
        "fsync_s", "interference_ratio", "recovery_wall_s", "timeout_wall_s", "recovery_s",
        "compatibility_score", "permission_failure_count",
    ]
    metric_deltas: Dict[str, Any] = {}
    for metric in metric_keys:
        lv, rv = [], []
        for key in common_keys:
            lr, rr = lpairs[key], rpairs[key]
            ln, rn = _metric_number(lr, metric), _metric_number(rr, metric)
            if ln is not None and rn is not None:
                lv.append(ln); rv.append(rn)
        if lv:
            lm = float(median(lv)); rm = float(median(rv))
            metric_deltas[metric] = {"n_pairs": len(lv), "left_median": round(lm, 6), "right_median": round(rm, 6), "left_minus_right": round(lm - rm, 6)}
    agent_deltas: Dict[str, Any] = {}
    if l_is_agent and r_is_agent:
        l_mock_flag = left["groups"][lkey]["evidence_scope"] == "mock"
        r_mock_flag = right["groups"][rkey]["evidence_scope"] == "mock"
        for metric in ["verified_completion", "tokens_total", "tokens_input", "tokens_output", "calls_total", "calls_model", "calls_tool", "human_minutes"]:
            lv, rv = [], []
            for key in common_keys:
                lr, rr = lpairs[key], rpairs[key]
                ln, rn = _agent_number(lr, metric), _agent_number(rr, metric)
                if ln is not None and rn is not None:
                    lv.append(ln); rv.append(rn)
            if lv:
                lm = sum(lv) / len(lv); rm = sum(rv) / len(rv)
                agent_deltas[metric] = {
                    "n_pairs_with_values": len(lv),
                    "left_mean": round(lm, 4),
                    "right_mean": round(rm, 4),
                    "left_minus_right": round(lm - rm, 4),
                    "mock_involved": l_mock_flag or r_mock_flag,
                }
    if comparable:
        if controlled_os:
            verdict = "DESCRIPTIVE_PAIRED_TARGET_OS_COMPARISON"
            claim_scope = "paired descriptive comparison of two booted target-OS runs on matching hardware profile and instance set; not a universal architecture ranking"
        else:
            verdict = "DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM"
            claim_scope = "paired descriptive host-process-baseline comparison only; both runs are on host processes, not booted BloodOS/T3OS/Ubuntu images"
    else:
        verdict = "NOT_COMPARABLE"
        claim_scope = "comparison refused as controlled; fix mismatches or label as uncontrolled only"
    result = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "generated_utc": utc_now(),
        "left": {
            "run_dir": left["dir"], "run_id": lmeta.get("run_id"), "group": lkey, "target_id": ltid,
            "model": left["groups"][lkey].get("model"), "evidence_scope": ls, "host_scope": l_scope,
            "plan_core_sha256": lplan.get("plan_core_sha256"), "instance_set_sha256": lplan.get("instance_set_sha256"),
            "hardware_profile_id": lprof_id, "results": len(lrows), "target_os_boot_measured": l_target_os,
        },
        "right": {
            "run_dir": right["dir"], "run_id": rmeta.get("run_id"), "group": rkey, "target_id": rtid,
            "model": right["groups"][rkey].get("model"), "evidence_scope": rs, "host_scope": r_scope,
            "plan_core_sha256": rplan.get("plan_core_sha256"), "instance_set_sha256": rplan.get("instance_set_sha256"),
            "hardware_profile_id": rprof_id, "results": len(rrows), "target_os_boot_measured": r_target_os,
        },
        "comparability": {
            "comparable": comparable,
            "controlled_os_comparison": controlled_os,
            "reasons_not_comparable": reasons,
            "checks": {
                "instance_set_equal": lplan.get("instance_set_sha256") == rplan.get("instance_set_sha256"),
                "suite_equal": lplan.get("suite", {}).get("suite_sha256") == rplan.get("suite", {}).get("suite_sha256"),
                "profile_equal": lplan.get("profile") == rplan.get("profile"),
                "repeats_equal": lplan.get("repeats") == rplan.get("repeats"),
                "split_equal": lplan.get("split") == rplan.get("split"),
                "hardware_profile_equal": bool(lprof_id and rprof_id and lprof_id == rprof_id),
                "evidence_scope_equal": l_scope == r_scope,
                "both_target_os_boot_measured": l_target_os and r_target_os,
            },
            "controlled_covariates": ["instance_set_sha256", "suite_sha256", "profile", "repeats", "split", "hardware_profile_id", "evidence_scope", "workload_order_seed"],
        },
        "verdict": verdict,
        "claim_scope": claim_scope,
        "paired": {
            "common_instance_repeat_pairs": len(common_keys),
            "scored_pairs_compared": n_pairs,
            "skipped_pairs_excluded": skipped_pairs,
            "only_left_pairs": len(only_left),
            "only_right_pairs": len(only_right),
            "left_pass_rate": l_pass_rate,
            "right_pass_rate": r_pass_rate,
            "left_pass_count": sum(1 for p in pairs if p["left_status"] == "pass"),
            "right_pass_count": sum(1 for p in pairs if p["right_status"] == "pass"),
            "left_minus_right_pass_rate": round(l_pass_rate - r_pass_rate, 4) if l_pass_rate is not None and r_pass_rate is not None else None,
            "paired_left_wins": wins,
            "paired_right_wins": losses,
            "paired_ties": ties,
            "outcomes": pairs,
        },
        "dimension_deltas": dim_deltas,
        "metric_deltas": metric_deltas,
        "agent_deltas": agent_deltas,
        "gaps": [
            "Paired output is descriptive; it does not establish statistical significance or architecture-suitability beyond this workload set.",
            "Host-process baseline comparisons are not OS image comparisons even when hardware profile matches.",
        ],
    }
    if not comparable:
        result["gaps"].append("Comparison is NOT_COMPARABLE because: " + ", ".join(reasons))
    return result



def _aggregate_comparisons(comps: List[Dict[str, Any]], left: Dict[str, Any], right: Dict[str, Any]) -> Dict[str, Any]:
    all_comp = all(c["comparability"]["comparable"] for c in comps)
    all_os = all_comp and all(c["comparability"]["controlled_os_comparison"] for c in comps)
    reasons: List[str] = []
    for c in comps:
        g = c["left"]["group"]
        for r in c["comparability"]["reasons_not_comparable"]:
            reasons.append(f"{g}:{r}")
    scored = sum(c["paired"]["scored_pairs_compared"] for c in comps)
    left_pass = sum(c["paired"]["left_pass_count"] for c in comps)
    right_pass = sum(c["paired"]["right_pass_count"] for c in comps)
    lp = round(left_pass / scored, 4) if scored else None
    rp = round(right_pass / scored, 4) if scored else None
    if all_comp:
        verdict = "DESCRIPTIVE_PAIRED_TARGET_OS_COMPARISON" if all_os else "DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM"
        claim_scope = (
            "aggregate paired descriptive comparison across groups; all groups matched controlled checks; "
            + ("target-OS boot evidence present" if all_os else "host-process baseline only, NOT an OS-image claim")
        )
    else:
        verdict = "NOT_COMPARABLE"
        claim_scope = "at least one group failed controlled comparability checks; comparison refused as controlled"
    def merge_weighted(entries_by_key: List[Dict[str, Dict[str, Any]]], value_keys: Tuple[str, str]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        keys = sorted({k for e in entries_by_key for k in e})
        for k in keys:
            parts = [e[k] for e in entries_by_key if k in e and e[k].get("n_pairs", e[k].get("n_pairs_with_values", 0)) > 0]
            if not parts:
                continue
            weights = [p.get("n_pairs", p.get("n_pairs_with_values", 1)) for p in parts]
            total_w = sum(weights)
            merged: Dict[str, Any] = {"n_pairs": total_w, "n_groups": len(parts)}
            for vk in value_keys:
                if all(vk in p for p in parts):
                    merged[vk] = round(sum(p[vk] * w for p, w in zip(parts, weights)) / total_w, 6)
            if "left_minus_right" not in merged and "left_mean" in merged and "right_mean" in merged:
                merged["left_minus_right"] = round(merged["left_mean"] - merged["right_mean"], 6)
            if "left_minus_right" not in merged and "left_median" in merged and "right_median" in merged:
                merged["left_minus_right"] = round(merged["left_median"] - merged["right_median"], 6)
            if "mock_involved" in parts[0]:
                merged["mock_involved"] = any(p.get("mock_involved") for p in parts)
            out[k] = merged
        return out
    dim_deltas = merge_weighted([c["dimension_deltas"] for c in comps], ("left_mean", "right_mean"))
    metric_deltas = merge_weighted([c["metric_deltas"] for c in comps], ("left_median", "right_median"))
    agent_deltas = merge_weighted([c["agent_deltas"] for c in comps], ("left_mean", "right_mean"))
    gap_set: List[str] = []
    for c in comps:
        for gap in c["gaps"]:
            if gap not in gap_set:
                gap_set.append(gap)
    gap_set.append(f"Aggregate combines {len(comps)} result groups (e.g. non-agent suite and agent harness groups); inspect group_comparisons for per-group detail.")
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "generated_utc": utc_now(),
        "aggregate": True,
        "group_count": len(comps),
        "group_comparisons": comps,
        "left": {
            "run_dir": left["dir"], "run_id": left["run_meta"].get("run_id"),
            "groups": [c["left"] for c in comps],
        },
        "right": {
            "run_dir": right["dir"], "run_id": right["run_meta"].get("run_id"),
            "groups": [c["right"] for c in comps],
        },
        "comparability": {
            "comparable": all_comp,
            "controlled_os_comparison": all_os,
            "reasons_not_comparable": reasons,
            "checks": {
                "all_groups_comparable": all_comp,
                "all_groups_same_hardware_profile": all(c["comparability"]["checks"]["hardware_profile_equal"] for c in comps),
                "all_groups_same_instance_set": all(c["comparability"]["checks"]["instance_set_equal"] for c in comps),
                "all_groups_same_evidence_scope": all(c["comparability"]["checks"]["evidence_scope_equal"] for c in comps),
            },
            "controlled_covariates": ["per-group controlled checks"],
        },
        "verdict": verdict,
        "claim_scope": claim_scope,
        "paired": {
            "common_instance_repeat_pairs": sum(c["paired"]["common_instance_repeat_pairs"] for c in comps),
            "scored_pairs_compared": scored,
            "skipped_pairs_excluded": sum(c["paired"]["skipped_pairs_excluded"] for c in comps),
            "only_left_pairs": sum(c["paired"]["only_left_pairs"] for c in comps),
            "only_right_pairs": sum(c["paired"]["only_right_pairs"] for c in comps),
            "left_pass_rate": lp,
            "right_pass_rate": rp,
            "left_pass_count": left_pass,
            "right_pass_count": right_pass,
            "left_minus_right_pass_rate": round(lp - rp, 4) if lp is not None and rp is not None else None,
            "paired_left_wins": sum(c["paired"]["paired_left_wins"] for c in comps),
            "paired_right_wins": sum(c["paired"]["paired_right_wins"] for c in comps),
            "paired_ties": sum(c["paired"]["paired_ties"] for c in comps),
            "outcomes": [o for c in comps for o in c["paired"]["outcomes"]],
        },
        "dimension_deltas": dim_deltas,
        "metric_deltas": metric_deltas,
        "agent_deltas": agent_deltas,
        "gaps": gap_set,
    }


def compare_runs(
    *,
    left: Dict[str, Any],
    right: Dict[str, Any],
    left_group: Optional[str] = None,
    right_group: Optional[str] = None,
    allow_uncontrolled: bool = False,
) -> Dict[str, Any]:
    lgroups = sorted(left["groups"])
    rgroups = sorted(right["groups"])
    if not left["results"] or not right["results"]:
        return _compare_single(left=left, right=right, left_group=left_group, right_group=right_group, allow_uncontrolled=allow_uncontrolled)
    if left_group is None and right_group is None and (len(lgroups) > 1 or len(rgroups) > 1):
        if lgroups == rgroups:
            comps = [
                _compare_single(left=left, right=right, left_group=g, right_group=g, allow_uncontrolled=allow_uncontrolled)
                for g in lgroups
            ]
            return _aggregate_comparisons(comps, left, right)
    return _compare_single(left=left, right=right, left_group=left_group, right_group=right_group, allow_uncontrolled=allow_uncontrolled)


def render_compare_markdown(result: Dict[str, Any]) -> str:
    lines = ["# Controlled Comparison Report", ""]
    lines.append(f"- Generated: `{result['generated_utc']}`")
    lines.append(f"- Verdict: **{result['verdict']}**")
    lines.append(f"- Claim scope: {result['claim_scope']}")
    lines.append("")
    lines.append("## Runs")
    lines.append("")
    if result.get("aggregate"):
        for side in ["left", "right"]:
            r = result[side]
            lines.append(f"- **{side}**: `{r['run_dir']}` run `{r['run_id']}` groups={len(r['groups'])}")
            for g in r["groups"]:
                lines.append(f"  - group `{g['group']}` target `{g['target_id']}` scope `{g['host_scope']}` hardware `{g['hardware_profile_id']}` results={g['results']}")
    else:
        for side in ["left", "right"]:
            r = result[side]
            lines.append(f"- **{side}**: `{r['run_dir']}` run `{r['run_id']}` group `{r['group']}` target `{r['target_id']}` scope `{r['host_scope']}` hardware `{r['hardware_profile_id']}`")
    lines.append("")
    lines.append("## Comparability checks")
    lines.append("")
    for k, v in result["comparability"]["checks"].items():
        lines.append(f"- {k}: **{v}**")
    if result["comparability"]["reasons_not_comparable"]:
        lines.append("- NOT COMPARABLE reasons: " + ", ".join(result["comparability"]["reasons_not_comparable"]))
    else:
        lines.append("- All controlled checks passed for the declared scope.")
    lines.append("")
    if result.get("aggregate"):
        lines.append("## Group comparison summaries")
        lines.append("")
        lines.append("| Group | verdict | comparable | scored pairs | left pass rate | right pass rate |")
        lines.append("|---|---|---|---:|---:|---:|")
        for c in result.get("group_comparisons", []):
            lines.append(f"| `{c['left']['group']}` | {c['verdict']} | {c['comparability']['comparable']} | {c['paired']['scored_pairs_compared']} | {c['paired']['left_pass_rate']} | {c['paired']['right_pass_rate']} |")
        lines.append("")
    p = result["paired"]
    lines.append("## Paired outcomes")
    lines.append("")
    lines.append(f"- Common instance×repeat pairs: {p['common_instance_repeat_pairs']}; scored pairs: {p['scored_pairs_compared']}; skipped excluded: {p['skipped_pairs_excluded']}")
    lines.append(f"- Pass rate left {p['left_pass_rate']} vs right {p['right_pass_rate']}; delta (left-right) {p['left_minus_right_pass_rate']}")
    lines.append(f"- Paired wins left/right/ties: {p['paired_left_wins']} / {p['paired_right_wins']} / {p['paired_ties']}")
    lines.append("")
    if result["dimension_deltas"]:
        lines.append("### Dimension deltas")
        lines.append("")
        lines.append("| Dimension | pairs | left mean | right mean | left-right |")
        lines.append("|---|---:|---:|---:|---:|")
        for k, v in result["dimension_deltas"].items():
            lines.append(f"| {k} | {v['n_pairs']} | {v['left_mean']} | {v['right_mean']} | {v.get('left_minus_right')} |")
        lines.append("")
    if result["metric_deltas"]:
        lines.append("### Metric deltas (paired median)")
        lines.append("")
        lines.append("| Metric | pairs | left median | right median | left-right |")
        lines.append("|---|---:|---:|---:|---:|")
        for k, v in result["metric_deltas"].items():
            lines.append(f"| {k} | {v['n_pairs']} | {v['left_median']} | {v['right_median']} | {v.get('left_minus_right')} |")
        lines.append("")
    if result["agent_deltas"]:
        lines.append("### Agent deltas (mean paired; mock involvement flagged)")
        lines.append("")
        lines.append("| Metric | pairs | left | right | left-right | mock involved |")
        lines.append("|---|---:|---:|---:|---:|---|")
        for k, v in result["agent_deltas"].items():
            lines.append(f"| {k} | {v.get('n_pairs_with_values')} | {v['left_mean']} | {v['right_mean']} | {v.get('left_minus_right')} | {v['mock_involved']} |")
        lines.append("")
    lines.append("## Gaps / non-claims")
    lines.append("")
    for gap in result["gaps"]:
        lines.append(f"- {gap}")
    lines.append("")
    return "\n".join(lines)


def write_comparison(result: Dict[str, Any], out_path: Path | str) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    clean_result = redact_obj(result)
    write_json(out_path, clean_result)
    md_path = out_path.with_suffix(".md")
    md_path.write_text(redact_text(render_compare_markdown(clean_result)), encoding="utf-8")
    return out_path
