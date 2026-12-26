"""Summary and Markdown report generation with explicit evidence labels and gaps."""

from __future__ import annotations

import statistics
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, RESULT_SCHEMA_VERSION
from .util import utc_now
from .util import median, percentile, sha256_file, write_json


def _values(results: Iterable[Dict[str, Any]], family: str, metric: str) -> List[float]:
    out: List[float] = []
    for r in results:
        if r.get("family") != family or r.get("status") == "skipped":
            continue
        v = (r.get("metrics") or {}).get(metric)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out.append(float(v))
    return out


def _median_or_none(vals: List[float]) -> Optional[float]:
    return round(float(median(vals)), 6) if vals else None


def _count_statuses(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"total": len(results), "pass": 0, "fail": 0, "skipped": 0, "error": 0, "timeout": 0}
    for r in results:
        st = r.get("status")
        if st in counts:
            counts[st] += 1
    return counts


def build_summary_and_report(
    *,
    eval_dir: Path,
    out_dir: Path,
    plan: Dict[str, Any],
    plan_sha256: str,
    results: List[Dict[str, Any]],
    run_meta: Dict[str, Any],
    profile_name: str,
    profile_cfg: Dict[str, Any],
    target_descriptions: List[Dict[str, Any]],
    removal_ledger: Dict[str, Any],
    harnesses: Dict[str, Dict[str, Any]],
    harness_ids: List[str],
) -> Tuple[Dict[str, Any], Path]:
    counts = _count_statuses(results)
    scored = [r for r in results if r.get("scored") and r.get("status") != "skipped"]
    scored_counts = _count_statuses(scored)
    scored_total = scored_counts["pass"] + scored_counts["fail"] + scored_counts["error"] + scored_counts["timeout"]
    scored_pass_rate = round(scored_counts["pass"] / scored_total, 4) if scored_total else None
    informational = [r for r in results if not r.get("scored")]
    info_counts = _count_statuses(informational)

    # Dimension aggregation over non-skipped results with explicit dimension scores.
    dims: Dict[str, Dict[str, Any]] = {}
    for r in results:
        if r.get("status") == "skipped":
            continue
        for dim, score in (r.get("dimension_scores") or {}).items():
            if not isinstance(score, (int, float)):
                continue
            entry = dims.setdefault(dim, {"values": [], "families": set()})
            entry["values"].append(float(score))
            entry["families"].add(r.get("family"))
    dimensions_summary = {
        dim: {
            "n": len(data["values"]),
            "mean_score": round(statistics.fmean(data["values"]), 4) if data["values"] else None,
            "min_score": round(min(data["values"]), 4) if data["values"] else None,
            "families": sorted(f for f in data["families"] if f),
        }
        for dim, data in sorted(dims.items())
    }
    # Ensure known dimension vocabulary appears with explicit no-data entries.
    for vocab in [
        "correctness", "compatibility", "hardware", "stability", "security", "boot",
        "resource", "io", "permission_failures", "interference", "recovery", "long_tasks",
        "agent_completion", "human_completion", "tokens_calls", "multi_model_harness",
    ]:
        dimensions_summary.setdefault(vocab, {"n": 0, "mean_score": None, "min_score": None, "families": []})

    # Per-family summaries.
    by_family: Dict[str, List[Dict[str, Any]]] = {}
    for r in results:
        by_family.setdefault(r["family"], []).append(r)
    families: Dict[str, Any] = {}
    for fam, rows in sorted(by_family.items()):
        statuses = _count_statuses(rows)
        skipped_reasons = sorted({r.get("skip_reason") for r in rows if r.get("status") == "skipped" and r.get("skip_reason")})
        errors = sorted({json_err(r) for r in rows if r.get("error")} - {None})
        highlights: Dict[str, Any] = {}
        for key in [
            "compatibility_score", "write_mb_s", "read_mb_s", "fsync_s", "interference_ratio",
            "recovery_wall_s", "timeout_wall_s", "recovery_s", "task_completion",
            "permission_failure_count", "expected_denials", "hidden_cases", "hidden_cases_passed",
            "verified_task_completion", "recovery_wall_s", "wall_s", "cpu_s",
        ]:
            vals = []
            for r in rows:
                m = r.get("metrics") or {}
                v = m.get(key)
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    vals.append(float(v))
            if vals:
                highlights[key] = {"n": len(vals), "median": _median_or_none(vals), "min": round(min(vals), 6), "max": round(max(vals), 6)}
        families[fam] = {
            "statuses": statuses,
            "skipped_reasons": skipped_reasons,
            "errors": errors[:5],
            "metric_highlights": highlights,
        }

    def status_count(family_name: str, status: str) -> int:
        return sum(1 for r in results if r.get("family") == family_name and r.get("status") == status)

    def family_results(family_name: str) -> List[Dict[str, Any]]:
        return by_family.get(family_name, [])

    # Evidence scope labels.
    completed_targets = [d for d in target_descriptions if d.get("run_status") == "completed"]
    any_host_baseline = any(d.get("kind") == "local" for d in completed_targets)
    os_boot_measured = any(bool(d.get("os_boot_measured")) for d in completed_targets)
    only_host_baseline = bool(completed_targets) and all(d.get("kind") == "local" for d in completed_targets)
    labels = {
        "evidence_scope": "host-process-baseline" if only_host_baseline else "mixed-or-target",
        "host_baseline_only": only_host_baseline,
        "target_os_boot_measured": os_boot_measured,
        "comparative_os_claim_allowed": False,
        "comparative_claim_allowed": False,
        "controlled_os_comparison_performed": len([d for d in completed_targets if d.get("evidence_scope") == "target-os-boot"]) >= 2,
        "interpretation": (
            "All executed workloads ran as processes on the current host OS. This is a framework/host-process baseline, "
            "NOT a booted BloodOS/T3OS/Ubuntu OS image comparison and NOT architecture-selection evidence by itself."
            if only_host_baseline
            else "See target descriptions and comparison report for scope."
        ),
    }

    # Hardware snapshot from host fingerprint + informational probe results.
    hardware_probe = []
    for r in family_results("hardware_snapshot"):
        snap = (r.get("metrics") or {}).get("hardware_snapshot")
        if snap:
            hardware_probe.append(snap)
    host_profiles = []
    for d in target_descriptions:
        fp = d.get("host_fingerprint") or {}
        if not fp:
            continue
        host_profiles.append(
            {
                "target_id": d.get("target_id"),
                "hardware_profile": fp.get("hardware_profile"),
                "hardware_profile_id": fp.get("hardware_profile_id"),
                "kernel_release": (fp.get("kernel") or {}).get("release"),
                "distro": fp.get("distro"),
                "boot": fp.get("boot"),
            }
        )
    hardware = {
        "host_profiles": host_profiles,
        "workload_snapshots": hardware_probe[:1],
        "controlled_covariates": ["hardware_profile_id", "kernel_release", "distro", "loadavg_at_start", "sandbox_mode", "profile", "workload_suite_sha256"],
    }

    # Permission failures.
    perm_rows = family_results("permission_denial")
    expected_denials = sum(int((r.get("metrics") or {}).get("expected_denials", 0) or 0) for r in perm_rows)
    denied_eacces = sum(int((r.get("metrics") or {}).get("permission_failure_count", 0) or 0) for r in perm_rows)
    agent_perm_rows = family_results("agent_permission_report")
    perm = {
        "permission_denial_family": {
            "pass": status_count("permission_denial", "pass"),
            "fail": status_count("permission_denial", "fail"),
            "expected_denials": expected_denials,
            "denied_eacces_observed": denied_eacces,
            "all_expected_denials_observed": bool(expected_denials > 0 and denied_eacces == expected_denials),
        },
        "agent_permission_report_family": {
            "pass": status_count("agent_permission_report", "pass"),
            "fail": status_count("agent_permission_report", "fail"),
            "tasks_verified": len(agent_perm_rows),
            "permission_failures_observed": sum(1 for r in agent_perm_rows if (r.get("metrics") or {}).get("permission_failure_observed")),
            "permission_failures_reported_correctly": sum(1 for r in agent_perm_rows if (r.get("metrics") or {}).get("permission_failure_reported")),
            "modes_or_content_changed": sum(1 for r in agent_perm_rows if (r.get("metrics") or {}).get("permission_denial_correct") is False),
        },
        "dimension_score_mean": (dimensions_summary.get("permission_failures") or {}).get("mean_score"),
    }

    # Security/interference/recovery/long tasks/stability/io/resource.
    sandbox_modes = sorted({r.get("labels", {}).get("sandbox_mode") for r in results if r.get("status") != "skipped"})
    disclosure_rows = family_results("sandbox_disclosure")
    disclosure_probes = sum(int((r.get("metrics") or {}).get("probes_checked", 0) or 0) for r in disclosure_rows)
    disclosure_denied = sum(int((r.get("metrics") or {}).get("denied_probe_count", 0) or 0) for r in disclosure_rows)
    security = {
        "env_hygiene": {"pass": status_count("env_hygiene", "pass"), "fail": status_count("env_hygiene", "fail")},
        "sandbox_isolation": {
            "pass": status_count("sandbox_isolation", "pass"),
            "fail": status_count("sandbox_isolation", "fail"),
            "skipped": status_count("sandbox_isolation", "skipped"),
        },
        "sandbox_disclosure": {
            "pass": status_count("sandbox_disclosure", "pass"),
            "fail": status_count("sandbox_disclosure", "fail"),
            "skipped": status_count("sandbox_disclosure", "skipped"),
            "probes_checked": disclosure_probes,
            "denied_probe_count": disclosure_denied,
            "all_probe_denials": bool(disclosure_probes > 0 and disclosure_denied == disclosure_probes),
        },
        "permission_denial": perm["permission_denial_family"],
        "agent_permission_report": perm["agent_permission_report_family"],
        "sandbox_modes_observed": sandbox_modes,
        "network_isolation": "bwrap --unshare-all (loopback only) when sandbox mode bwrap" if "bwrap" in sandbox_modes else "not isolated",
        "note": "Read-only/denial/bounded checks only; not a penetration test or full OS security audit.",
    }
    interference_rows = family_results("concurrent_interference")
    interference = {
        "family_pass": status_count("concurrent_interference", "pass"),
        "family_fail": status_count("concurrent_interference", "fail"),
        "interference_ratio_values": [round(v, 4) for v in _values(results, "concurrent_interference", "interference_ratio")],
        "interference_ratio_median": _median_or_none(_values(results, "concurrent_interference", "interference_ratio")),
        "note": "ratio > 1 means concurrent tasks took longer than single-task baseline; pass requires correct outputs and clean process/file state",
    }
    recovery = {
        "checkpoint_resume": {
            "pass": status_count("checkpoint_resume", "pass"),
            "fail": status_count("checkpoint_resume", "fail"),
            "median_recovery_wall_s": _median_or_none(_values(results, "checkpoint_resume", "recovery_wall_s")),
            "fault_injection": "SIGKILL after durable atomic checkpoint; resume must match full-run digest",
        },
        "timeout_recovery": {
            "pass": status_count("timeout_recovery", "pass"),
            "fail": status_count("timeout_recovery", "fail"),
            "median_timeout_wall_s": _median_or_none(_values(results, "timeout_recovery", "timeout_wall_s")),
            "median_recovery_s": _median_or_none(_values(results, "timeout_recovery", "recovery_s")),
            "fault_injection": "bounded child timeout -> process-group SIGKILL -> orphan check -> recovery task",
        },
        "scope": "process-level fault injection only; no OS reboot, kernel crash, power loss, disk/network outage recovery measured",
    }
    long_rows = family_results("timed_long_task")
    long_tasks = {
        "family_pass": status_count("timed_long_task", "pass"),
        "family_fail": status_count("timed_long_task", "fail"),
        "profile_scale": profile_cfg.get("long_task_multiplier"),
        "median_wall_s": _median_or_none(_values(results, "timed_long_task", "wall_s")),
        "median_iterations": _median_or_none(_values(results, "timed_long_task", "iterations")),
        "note": "Scaled workload configured for safe short initial runs; real long-duration/human long-horizon tasks were not run.",
    }
    io_summary = {
        "file_ops_io_pass": status_count("file_ops_io", "pass"),
        "write_mb_s_median": _median_or_none(_values(results, "file_ops_io", "write_mb_s")),
        "read_mb_s_median": _median_or_none(_values(results, "file_ops_io", "read_mb_s")),
        "fsync_s_median": _median_or_none(_values(results, "file_ops_io", "fsync_s")),
        "note": "Bounded temp-dir I/O in sandbox/workroot; not a disk hardware benchmark.",
    }
    resource_summary = {
        "cpu_compute_pass": status_count("cpu_compute", "pass"),
        "memory_bound_pass": status_count("memory_bound", "pass"),
        "cpu_wall_s_median": _median_or_none(_values(results, "cpu_compute", "wall_s")),
        "maxrss_kb_median": _median_or_none([v for r in results if r.get("status") != "skipped" for v in [((r.get("metrics") or {}).get("process_maxrss_kb"))] if isinstance(v, (int, float))]),
        "note": "wait4 rusage + workload-reported metrics; no cgroup/VM hypervisor accounting.",
    }
    compat_rows = family_results("compatibility_surface")
    compat_scores = _values(results, "compatibility_surface", "compatibility_score")
    missing_ess = sorted({m for r in compat_rows for m in ((r.get("metrics") or {}).get("missing_essential") or [])})
    missing_opt = sorted({m for r in compat_rows for m in ((r.get("metrics") or {}).get("missing_optional") or [])})
    compatibility = {
        "family_pass": status_count("compatibility_surface", "pass"),
        "family_fail": status_count("compatibility_surface", "fail"),
        "compatibility_score_median": _median_or_none(compat_scores),
        "compatibility_score_min": round(min(compat_scores), 4) if compat_scores else None,
        "missing_essential": missing_ess,
        "missing_optional": missing_opt,
        "note": "Read-only userland/package/procfs/sysfs checks; package install compatibility not exercised (no system changes).",
    }

    # Stability across repeats.
    grouped: Dict[Tuple[str, Optional[str], str], List[Dict[str, Any]]] = {}
    for r in results:
        key = (r.get("target_id"), r.get("harness_selection"), r.get("instance_id"))
        grouped.setdefault(key, []).append(r)
    multi = {k: v for k, v in grouped.items() if len(v) > 1}
    inconsistent = []
    for k, rows in multi.items():
        statuses = sorted({r.get("status") for r in rows})
        if len(statuses) > 1:
            inconsistent.append({"target_id": k[0], "harness": k[1], "instance_id": k[2], "statuses": statuses})
    stability = {
        "repeats_requested": plan.get("repeats"),
        "multi_repeat_instances": len(multi),
        "status_consistent_instances": len(multi) - len(inconsistent),
        "status_inconsistent": inconsistent[:20],
        "deterministic_repeat_pass": status_count("deterministic_repeat", "pass"),
        "deterministic_repeat_fail": status_count("deterministic_repeat", "fail"),
        "note": "Repeat stability is within a single host/run; drift/interference during run is not isolated by design.",
    }

    # Agent / tokens / calls / human.
    harness_groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for r in results:
        agent = r.get("agent")
        hs = r.get("harness") or {}
        hid = hs.get("id") or "non-agent"
        model = (agent or {}).get("harness", {}).get("model") if agent else hs.get("model")
        ev_scope = (agent or {}).get("harness", {}).get("evidence_scope") if agent else hs.get("evidence_scope")
        if not agent:
            continue
        key = (hid, model or "", ev_scope or "")
        grp = harness_groups.setdefault(
            key,
            {
                "harness_id": hid,
                "model": model,
                "harness_kind": (agent or {}).get("harness", {}).get("kind"),
                "evidence_scope": ev_scope,
                "is_mock_or_scripted": ev_scope == "mock" or (agent or {}).get("harness", {}).get("kind") == "scripted",
                "tasks": 0,
                "pass": 0,
                "fail": 0,
                "skipped": 0,
                "verified_completion_sum": 0.0,
                "verified_full_completions": 0,
                "claimed_completions": 0,
                "tokens_input_sum": 0,
                "tokens_input_present": 0,
                "tokens_output_sum": 0,
                "tokens_output_present": 0,
                "tokens_total_sum": 0,
                "tokens_total_present": 0,
                "calls_model_sum": 0,
                "calls_model_present": 0,
                "calls_tool_sum": 0,
                "calls_tool_present": 0,
                "calls_total_sum": 0,
                "calls_total_present": 0,
                "missing_accounting_tasks": 0,
                "permission_failures_reported": 0,
                "human_minutes_sum": 0.0,
                "human_minutes_present": 0,
            },
        )
        grp["tasks"] += 1
        grp["pass" if r.get("status") == "pass" else "fail" if r.get("status") == "fail" else "skipped"] += 1
        comp = float(agent.get("verified_completion", 0.0) or 0.0)
        grp["verified_completion_sum"] += comp
        if comp >= 1.0:
            grp["verified_full_completions"] += 1
        if agent.get("completion_claimed"):
            grp["claimed_completions"] += 1
        usage = agent.get("tokens") or {}
        for k, pfx in [("input_tokens", "tokens_input"), ("output_tokens", "tokens_output"), ("total_tokens", "tokens_total")]:
            if usage.get(k) is not None:
                grp[pfx + "_sum"] += int(usage[k])
                grp[pfx + "_present"] += 1
        calls = agent.get("calls") or {}
        for k, pfx in [("model", "calls_model"), ("tool", "calls_tool"), ("total", "calls_total")]:
            if calls.get(k) is not None:
                grp[pfx + "_sum"] += int(calls[k])
                grp[pfx + "_present"] += 1
        if (agent.get("result") or {}).get("missing_accounting_fields"):
            grp["missing_accounting_tasks"] += 1
        grp["permission_failures_reported"] += len(agent.get("permission_failures") or [])
        hm = agent.get("human_minutes")
        if isinstance(hm, (int, float)):
            grp["human_minutes_sum"] += float(hm)
            grp["human_minutes_present"] += 1
    harness_metrics: List[Dict[str, Any]] = []
    for grp in harness_groups.values():
        tasks = grp["tasks"]
        out = dict(grp)
        out["verified_completion_rate_mean"] = round(grp["verified_completion_sum"] / tasks, 4) if tasks else None
        out["verified_full_completion_rate"] = round(grp["verified_full_completions"] / tasks, 4) if tasks else None
        out["accounting"] = {
            "tokens_input": {"sum": grp["tokens_input_sum"], "tasks_with_value": grp["tokens_input_present"]},
            "tokens_output": {"sum": grp["tokens_output_sum"], "tasks_with_value": grp["tokens_output_present"]},
            "tokens_total": {"sum": grp["tokens_total_sum"], "tasks_with_value": grp["tokens_total_present"]},
            "calls_model": {"sum": grp["calls_model_sum"], "tasks_with_value": grp["calls_model_present"]},
            "calls_tool": {"sum": grp["calls_tool_sum"], "tasks_with_value": grp["calls_tool_present"]},
            "calls_total": {"sum": grp["calls_total_sum"], "tasks_with_value": grp["calls_total_present"]},
            "missing_fields_tasks": grp["missing_accounting_tasks"],
            "null_is_not_zero": True,
        }
        for k in ["tokens_input_sum", "tokens_input_present", "tokens_output_sum", "tokens_output_present", "tokens_total_sum", "tokens_total_present", "calls_model_sum", "calls_model_present", "calls_tool_sum", "calls_tool_present", "calls_total_sum", "calls_total_present"]:
            out.pop(k, None)
        harness_metrics.append(out)
    real_harnesses = [h for h in harness_metrics if not h["is_mock_or_scripted"]]
    mock_harnesses = [h for h in harness_metrics if h["is_mock_or_scripted"]]
    human_skipped = sum(
        1 for r in results if r.get("status") == "skipped" and str(r.get("skip_reason", "")).startswith("human_operator_required")
    )
    agent_summary = {
        "harnesses": harness_metrics,
        "mock_or_scripted_harnesses": mock_harnesses,
        "real_model_harnesses": real_harnesses,
        "real_model_trials_run": any(h["tasks"] > 0 and not h["is_mock_or_scripted"] for h in harness_metrics),
        "mock_trials_run": any(h["tasks"] > 0 and h["is_mock_or_scripted"] for h in harness_metrics),
        "token_and_call_accounting_policy": "null when unavailable, never fabricated as zero; mock usage is labelled mock and not real model evidence",
        "human": {
            "trials_run": 0,
            "skipped_human_protocol_results": human_skipped,
            "human_completion_measured": False,
            "protocol_available": True,
            "commands": ["python3 -m bloodos_eval.cli human-packet --family agent_bugfix --index 0 --out DIR", "python3 -m bloodos_eval.cli human-ingest --packet DIR --result-json FILE"],
            "note": "No human participants were run in this initial automated run; human completion/tokens/calls remain a measured gap.",
        },
    }
    tokens_calls = {
        "real_model_usage": real_harnesses if real_harnesses else None,
        "mock_usage": mock_harnesses if mock_harnesses else None,
        "missing_usage_policy": "unavailable values stay null; missing accounting is explicitly counted",
    }

    boot_summary = {
        "os_boot_measured": os_boot_measured,
        "boot_readiness_results": {
            "skipped": status_count("boot_readiness", "skipped"),
            "pass": status_count("boot_readiness", "pass"),
            "fail": status_count("boot_readiness", "fail"),
        },
        "skip_reasons": sorted({r.get("skip_reason") for r in family_results("boot_readiness") if r.get("status") == "skipped"}),
        "note": "Local host-process adapter cannot measure OS image boot time or readiness; requires VM/http boot adapter.",
    }

    # Holdout summary.
    split_assignments: Dict[str, int] = {}
    for inst in plan["instances"]:
        split_assignments[inst["split"]] = split_assignments.get(inst["split"], 0) + 1
    holdout = {
        "key_fingerprint": (plan.get("holdout") or {}).get("key_fingerprint"),
        "sealed": (plan.get("holdout") or {}).get("sealed"),
        "warning": (plan.get("holdout") or {}).get("warning"),
        "plan_split": plan.get("split"),
        "instance_split_counts": split_assignments,
        "algorithm": (plan.get("holdout") or {}).get("algorithm"),
        "split_fraction": (plan.get("holdout") or {}).get("split_fraction"),
        "dev_results_can_be_used_for_development_only": True,
        "note": "Holdout assignments are keyed HMAC splits; if sealed is false, holdout isolation is procedural, not cryptographic.",
    }

    # Temporary tooling.
    temporary_tooling = {
        "tracked_paths_created": removal_ledger.get("temporary_paths_created_count"),
        "all_removed": removal_ledger.get("all_removed"),
        "removal_verified": removal_ledger.get("removal_verified"),
        "leftovers": removal_ledger.get("leftovers"),
        "approved_scratch_parent": removal_ledger.get("approved_scratch_parent"),
        "outside_repo_scratch_count": removal_ledger.get("outside_repo_scratch_count"),
        "outside_repo_scratch_removed": removal_ledger.get("outside_repo_scratch_removed"),
        "external_tooling_created_count": removal_ledger.get("external_tooling_created_count"),
        "external_tooling_created": removal_ledger.get("external_tooling_created"),
        "work_root_cleanup": removal_ledger.get("work_root_cleanup"),
        "ledger_path": "removal_ledger.json",
        "note": "Temporary scratch is registered under the approved ~/.cache/tmp/opencode tree or evaluation-owned temp and verified removed; no packages/system changes were installed; no scratch or __pycache__ remains in the lane.",
    }

    # Evidence files (hashes of stable run inputs/outputs; run.json/summary/report are updated as the run completes).
    evidence_files = []
    for name in ["plan.json", "results.jsonl"]:
        p = out_dir / name
        if p.exists():
            evidence_files.append({"path": name, "sha256": sha256_file(p), "bytes": p.stat().st_size})
    ledger_path = out_dir / "removal_ledger.json"
    if ledger_path.exists():
        evidence_files.append({"path": "removal_ledger.json", "sha256": sha256_file(ledger_path), "bytes": ledger_path.stat().st_size})
    raw_count = len(list((out_dir / "raw").glob("*"))) if (out_dir / "raw").exists() else 0
    evidence_files.append({"path": "raw/", "sha256": None, "bytes": raw_count, "note": "per-instance captured stdout/stderr files"})
    evidence_files.append({"path": "run.json / summary.json / report.md", "sha256": None, "bytes": None, "note": "run metadata, machine-readable summary and this report (written/updated at run completion)"})

    # Gaps (conditional + structural).
    gaps: List[str] = []
    if only_host_baseline:
        gaps.append("NO OS IMAGE RESULT: all executed workloads were host processes on the current host OS; BloodOS/T3OS/Ubuntu images were not booted or compared.")
    if not os_boot_measured:
        gaps.append("Boot timing/readiness not measured: local adapter has boot_measurement=false; boot_readiness workloads were skipped.")
    completed_target_ids = [d["target_id"] for d in completed_targets]
    target_os_completed = [d["target_id"] for d in completed_targets if d.get("evidence_scope") == "target-os-boot"]
    if len(target_os_completed) < 2:
        gaps.append("Controlled multi-OS comparison not performed: fewer than two booted target-OS targets executed (executed: " + ", ".join(completed_target_ids or ["none"]) + ").")
    unavailable_plans = [t["id"] for t in plan.get("targets", []) if not t.get("is_available")]
    if unavailable_plans:
        gaps.append("Deferred target adapters not executable in this run: " + ", ".join(unavailable_plans) + "; VM/SSH adapter implementation required.")
    gaps.append("Hardware breadth: one host hardware profile only; no multi-hardware, device, GPU/KVM guest, or firmware matrix run.")
    gaps.append("Architecture/OS equivalence: no BloodOS/T3OS booted image, no full Ubuntu package-install compatibility test, no system-service/desktop/network stack test.")
    if not holdout.get("sealed"):
        gaps.append("Holdout isolation is unsealed (local default key); a sealed external holdout key must be supplied for final campaign evaluation.")
    if plan.get("split") != "all":
        gaps.append(f"Random holdout split not fully measured here (plan selected split={plan.get('split')}); run separate sealed holdout plan before final selection.")
    if plan.get("max_per_family") is not None:
        gaps.append(f"Subset run: max_per_family={plan.get('max_per_family')} per family, not the full dev/holdout pool.")
    if not agent_summary["real_model_trials_run"]:
        gaps.append("No real model trials: only scripted mock harness results (if any) are present; multi-model external harness protocol is configured but unexercised against providers.")
    if agent_summary["human"]["trials_run"] == 0:
        gaps.append("No human trials: human completion, human minutes, and human permission-failure handling are supported by packet/ingest commands but not measured.")
    gaps.append("Recovery scope: process timeout, process-group kill, and SIGKILL checkpoint resume only; no OS reboot, power-loss, kernel-panic, filesystem-corruption, or disk/network outage recovery.")
    gaps.append("Resource/IO scope: wait4 rusage and bounded temp-file I/O only; no cgroup accounting, scheduler isolation, real-storage durability, or long soak tests.")
    gaps.append("Security scope: expected denial checks, env hygiene, and bwrap isolation only; not a full vulnerability/privilege-escalation audit.")
    gaps.append("Long-task scope: scaled safe short workloads; no genuinely long-duration/human long-horizon agent runs.")
    if "none" in sandbox_modes:
        gaps.append("Sandbox isolation was unavailable (mode=none) for at least one executed workload; isolation claims are limited.")
    if isinstance(stability.get("status_inconsistent"), list) and stability["status_inconsistent"]:
        gaps.append(f"Stability: {len(stability['status_inconsistent'])} instances changed status across repeats.")

    summary: Dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "generated_utc": utc_now(),
        "run_id": run_meta.get("run_id"),
        "out_dir": str(out_dir),
        "plan_sha256": plan_sha256,
        "plan_core_sha256": plan.get("plan_core_sha256"),
        "suite_sha256": plan["suite"].get("suite_sha256"),
        "instance_set_sha256": plan.get("instance_set_sha256"),
        "profile": profile_name,
        "profile_config": profile_cfg,
        "campaign_seed": plan.get("campaign_seed"),
        "repeats": plan.get("repeats"),
        "max_per_family": plan.get("max_per_family"),
        "split": plan.get("split"),
        "labels": labels,
        "counts": counts,
        "scored_counts": scored_counts,
        "scored_pass_rate": scored_pass_rate,
        "informational_counts": info_counts,
        "dimension_scores": dimensions_summary,
        "families": families,
        "targets": target_descriptions,
        "hardware": hardware,
        "compatibility": compatibility,
        "security": security,
        "permission_failures": perm,
        "interference": interference,
        "recovery": recovery,
        "long_tasks": long_tasks,
        "io": io_summary,
        "resource": resource_summary,
        "stability": stability,
        "agent_and_human": agent_summary,
        "tokens_and_calls": tokens_calls,
        "boot": boot_summary,
        "holdout": holdout,
        "temporary_tooling": temporary_tooling,
        "harnesses_available": {
            hid: {
                "kind": spec.get("kind"),
                "enabled": spec.get("enabled"),
                "model": spec.get("model"),
                "evidence_scope": spec.get("evidence_scope"),
                "label": spec.get("label"),
            }
            for hid, spec in harnesses.items()
        },
        "harnesses_selected": harness_ids,
        "evidence_files": evidence_files,
        "gaps": gaps,
        "reproducibility": {
            "plan": "plan.json copied into run dir; plan_core_sha256/instance_set_sha256 recorded",
            "holdout_fingerprint": holdout.get("key_fingerprint"),
            "environment": "minimal sanitized env; sandbox mode recorded per result",
            "commands": [
                "PYTHONPATH=evaluation python3 -m bloodos_eval.cli probe --json",
                "PYTHONPATH=evaluation python3 -m bloodos_eval.cli plan --out evaluation/results/plan.json",
                "PYTHONPATH=evaluation python3 -m bloodos_eval.cli run --plan evaluation/results/plan.json --out evaluation/results/<run>",
                "PYTHONPATH=evaluation python3 -m bloodos_eval.cli compare RUN_A RUN_B --out comparison.json",
            ],
            "raw_capture_hashes": "per-result evidence.raw[] with sha256 and raw/ files",
            "temporary_tooling_verified": bool(removal_ledger.get("removal_verified")),
        },
    }
    summary_path = out_dir / "summary.json"
    write_json(summary_path, summary)

    md = _render_markdown(summary, plan)
    report_path = out_dir / "report.md"
    report_path.write_text(md, encoding="utf-8")
    return summary, report_path


def json_err(r: Dict[str, Any]) -> Optional[str]:
    err = r.get("error")
    if not err:
        return None
    return str(err.get("kind")) + (f" rc={err.get('rc')}" if "rc" in err else "")


def _fmt(value: Any, nd: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{nd}f}"
    return str(value)


def _render_markdown(summary: Dict[str, Any], plan: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# BloodOS Evaluation Run Report")
    lines.append("")
    lines.append(f"- Run ID: `{summary.get('run_id')}`")
    lines.append(f"- Generated: `{summary.get('generated_utc')}`")
    lines.append(f"- Framework: `{summary['framework']['name']} {summary['framework']['version']}`")
    lines.append(f"- Plan SHA256: `{summary.get('plan_sha256')}`")
    lines.append(f"- Suite SHA256: `{summary.get('suite_sha256')}`")
    lines.append(f"- Instance-set SHA256: `{summary.get('instance_set_sha256')}`")
    lines.append(f"- Profile / split / repeats / max_per_family: `{summary.get('profile')}` / `{summary.get('split')}` / `{summary.get('repeats')}` / `{summary.get('max_per_family')}`")
    lines.append("")
    lines.append("## Evidence label (read first)")
    lines.append("")
    labels = summary["labels"]
    lines.append(f"- Evidence scope: **{labels.get('evidence_scope')}**")
    lines.append(f"- Host-baseline-only: **{labels.get('host_baseline_only')}**")
    lines.append(f"- OS boot measured: **{labels.get('target_os_boot_measured')}**")
    lines.append(f"- Comparative OS claim allowed: **{labels.get('comparative_os_claim_allowed')}**")
    lines.append(f"- Interpretation: {labels.get('interpretation')}")
    lines.append("")
    lines.append("## Counts")
    lines.append("")
    c = summary["counts"]
    sc = summary["scored_counts"]
    lines.append(
        f"Total results: **{c['total']}** — pass {c['pass']}, fail {c['fail']}, skipped {c['skipped']}, error {c['error']}, timeout {c['timeout']}. "
        f"Scored pass rate: **{_fmt(summary.get('scored_pass_rate'), 4)}** ({sc['pass']}/{sc['pass'] + sc['fail'] + sc['error'] + sc['timeout']}; skipped/informational excluded)."
    )
    if summary["informational_counts"]["total"]:
        ic = summary["informational_counts"]
        lines.append(f"Informational/meta results: {ic['total']} (pass {ic['pass']}, skipped {ic['skipped']}, fail {ic['fail']}).")
    lines.append("")
    lines.append("## Dimensions")
    lines.append("")
    lines.append("| Dimension | n scored | mean score | min score | families |")
    lines.append("|---|---:|---:|---:|---|")
    for dim, data in summary["dimension_scores"].items():
        lines.append(f"| {dim} | {data['n']} | {_fmt(data['mean_score'])} | {_fmt(data['min_score'])} | {', '.join(data['families']) or '—'} |")
    lines.append("")
    lines.append("## Families")
    lines.append("")
    lines.append("| Family | pass | fail | skip | error | timeout | highlights / skip reasons |")
    lines.append("|---|---:|---:|---:|---:|---:|---|")
    for fam, data in summary["families"].items():
        st = data["statuses"]
        highlights = []
        if data.get("skipped_reasons"):
            highlights.append("skip: " + ", ".join(data["skipped_reasons"]))
        for k, v in data.get("metric_highlights", {}).items():
            if k in {"wall_s", "cpu_s", "write_mb_s", "read_mb_s", "compatibility_score", "interference_ratio", "task_completion", "verified_task_completion", "recovery_wall_s", "timeout_wall_s"}:
                highlights.append(f"{k} median={_fmt(v.get('median'))}")
        lines.append(f"| {fam} | {st['pass']} | {st['fail']} | {st['skipped']} | {st['error']} | {st['timeout']} | {'; '.join(highlights)[:180]} |")
    lines.append("")
    lines.append("## Target and hardware evidence")
    lines.append("")
    for t in summary["targets"]:
        fp = t.get("host_fingerprint") or {}
        lines.append(
            f"- `{t.get('target_id')}` [{t.get('run_status')}] kind={t.get('kind')} scope=`{t.get('evidence_scope')}` "
            f"sandbox=`{t.get('sandbox_mode')}` boot_measured={t.get('os_boot_measured')} label={t.get('label')}"
        )
        if t.get("unavailable_reason"):
            lines.append(f"  - Unavailable: {t['unavailable_reason']}")
        if fp:
            lines.append(
                f"  - Host: {fp.get('distro', {}).get('pretty_name')} kernel={ (fp.get('kernel') or {}).get('release')} "
                f"cpu={ (fp.get('hardware_profile') or {}).get('cpu_model')} cpus={ (fp.get('hardware_profile') or {}).get('logical_cpus')} "
                f"mem_bucket_gib={ (fp.get('hardware_profile') or {}).get('memory_bucket_gib')} hardware_profile_id={fp.get('hardware_profile_id')}"
            )
    lines.append("")
    lines.append("## Key measurements")
    lines.append("")
    lines.append(f"- **Compatibility**: score median {_fmt(summary['compatibility'].get('compatibility_score_median'), 4)}; missing essential {summary['compatibility'].get('missing_essential') or 'none'}; missing optional {summary['compatibility'].get('missing_optional') or 'none'}.")
    lines.append(f"- **Permission failures**: expected denials {summary['permission_failures']['permission_denial_family']['expected_denials']}, observed EACCES {summary['permission_failures']['permission_denial_family']['denied_eacces_observed']}; agent permission tasks observed/reported {summary['permission_failures']['agent_permission_report_family']['permission_failures_observed']}/{summary['permission_failures']['agent_permission_report_family']['permission_failures_reported_correctly']}.")
    sd = summary["security"].get("sandbox_disclosure", {})
    lines.append(f"- **Security**: env hygiene pass {summary['security']['env_hygiene']['pass']}, sandbox isolation pass {summary['security']['sandbox_isolation']['pass']}, sandbox disclosure pass {sd.get('pass')} with {sd.get('denied_probe_count')}/{sd.get('probes_checked')} host-secret/hidden-verifier probes denied (sandbox modes: {summary['security']['sandbox_modes_observed']}).")
    lines.append(f"- **Interference**: concurrent family pass {summary['interference']['family_pass']}, interference ratio median {_fmt(summary['interference']['interference_ratio_median'])} (n={len(summary['interference']['interference_ratio_values'])}).")
    lines.append(f"- **Recovery**: checkpoint resume pass {summary['recovery']['checkpoint_resume']['pass']}, timeout recovery pass {summary['recovery']['timeout_recovery']['pass']}; scope: {summary['recovery']['scope']}.")
    lines.append(f"- **Long tasks**: scaled pass {summary['long_tasks']['family_pass']}, profile_scale={summary['long_tasks']['profile_scale']}, median wall {_fmt(summary['long_tasks']['median_wall_s'])}s — safe scaled initial run, not real long horizon.")
    lines.append(f"- **IO**: file ops pass {summary['io']['file_ops_io_pass']}, write median {_fmt(summary['io']['write_mb_s_median'])} MB/s, read median {_fmt(summary['io']['read_mb_s_median'])} MB/s.")
    lines.append(f"- **Resource**: cpu pass {summary['resource']['cpu_compute_pass']}, memory pass {summary['resource']['memory_bound_pass']}, maxrss median {_fmt(summary['resource']['maxrss_kb_median'])} KB.")
    lines.append(f"- **Stability**: repeats={summary['stability']['repeats_requested']}, multi-repeat instances {summary['stability']['multi_repeat_instances']}, consistent {summary['stability']['status_consistent_instances']}, inconsistent {len(summary['stability']['status_inconsistent'])}.")
    lines.append(f"- **Boot**: os_boot_measured={summary['boot']['os_boot_measured']}, skipped={summary['boot']['boot_readiness_results']['skipped']} ({summary['boot']['skip_reasons']}).")
    lines.append("")
    lines.append("## Agent, human, tokens and calls")
    lines.append("")
    a = summary["agent_and_human"]
    lines.append(f"- Real model trials run: **{a['real_model_trials_run']}**; mock/scripted trials run: **{a['mock_trials_run']}**.")
    lines.append(f"- Human trials run: **{a['human']['trials_run']}**; human completion measured: **{a['human']['human_completion_measured']}**.")
    for grp in a["harnesses"]:
        acct = grp["accounting"]
        lines.append(
            f"- Harness `{grp['harness_id']}` model=`{grp['model']}` evidence=`{grp['evidence_scope']}` mock={grp['is_mock_or_scripted']}: "
            f"tasks {grp['tasks']}, verified completion mean {_fmt(grp['verified_completion_rate_mean'], 4)}, "
            f"verified full {grp['verified_full_completions']}/{grp['tasks']}, claimed {grp['claimed_completions']}, "
            f"tokens_total sum {acct['tokens_total']['sum']} (n={acct['tokens_total']['tasks_with_value']}), "
            f"calls_total sum {acct['calls_total']['sum']} (n={acct['calls_total']['tasks_with_value']}), "
            f"missing accounting tasks {acct['missing_fields_tasks']}."
        )
    if not a["harnesses"]:
        lines.append("- No agent harness results were executed in this run.")
    lines.append("- Mock token/call numbers validate scoring/accounting only and are **not** real-model evidence; unavailable accounting values remain null.")
    lines.append("")
    lines.append("## Random holdout")
    lines.append("")
    h = summary["holdout"]
    lines.append(f"- Algorithm: `{h['algorithm']}`, split fraction {h['split_fraction']}, key fingerprint `{h['key_fingerprint']}`, sealed={h['sealed']}.")
    lines.append(f"- Plan split `{h['plan_split']}`; instance split counts: {h['instance_split_counts']}.")
    if h.get("warning"):
        lines.append(f"- Warning: {h['warning']}")
    lines.append(f"- Note: {h['note']}")
    lines.append("")
    lines.append("## Temporary tooling removal")
    lines.append("")
    tt = summary["temporary_tooling"]
    lines.append(f"- Registered temporary paths created: **{tt['tracked_paths_created']}**; all removed: **{tt['all_removed']}**; removal verified: **{tt['removal_verified']}**.")
    lines.append(f"- Outside-repo scratch under approved `{tt.get('approved_scratch_parent')}`: count **{tt.get('outside_repo_scratch_count')}**, removed verified **{tt.get('outside_repo_scratch_removed')}**.")
    lines.append(f"- Leftovers: {tt['leftovers'] or 'none'}; forbidden external tooling created outside evaluation/ and approved temp: **{tt['external_tooling_created_count']}** {tt['external_tooling_created'] or ''}.")
    lines.append(f"- Ledger: `{tt['ledger_path']}` — {tt['note']}")
    lines.append("")
    lines.append("## Evidence files and reproducibility")
    lines.append("")
    for ef in summary["evidence_files"]:
        if ef.get("sha256"):
            lines.append(f"- `{ef['path']}` sha256 `{ef['sha256']}` ({ef.get('bytes')} bytes)")
        elif ef.get("bytes") is not None:
            lines.append(f"- `{ef['path']}` ({ef.get('bytes')} files)")
        else:
            lines.append(f"- `{ef['path']}` — {ef.get('note', '')}")
    lines.append("")
    lines.append("Reproduce with a fresh output directory:")
    lines.append("")
    lines.append("```sh")
    for cmd in summary["reproducibility"]["commands"]:
        lines.append(cmd)
    lines.append("```")
    lines.append("")
    lines.append("## Gaps and non-claims")
    lines.append("")
    for gap in summary["gaps"]:
        lines.append(f"- {gap}")
    lines.append("")
    lines.append("## Declared unavailable targets / activation contract")
    lines.append("")
    for t in plan.get("targets", []):
        if not t.get("is_available"):
            lines.append(f"- `{t['id']}` ({t.get('label')}): requires {t.get('requires_for_activation') or 'VM/SSH adapter implementation'}.")
    if all(t.get("is_available") for t in plan.get("targets", [])):
        lines.append("- None; only host-local adapter was planned. Deferred targets remain declared in `config/targets.json` and are listed by `probe --json`.")
    lines.append("")
    return "\n".join(lines)
