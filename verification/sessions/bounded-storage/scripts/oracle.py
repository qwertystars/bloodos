#!/usr/bin/env python3
"""Deterministic combined oracle for the reconciled comparison lane.

Runs packaged copies of the lifetime source-model oracle, differential quota
model oracle, and bounded state explorer, writing every output inside this
lane. The state explorer is regenerated from packaged inputs and checked
byte-for-byte against packaged frozen expected-output copies. Produces
deterministic normalized comparison summaries and non-vacuous expected-outcome
bindings. Python-only model, not Blood/QEMU evidence.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402

WORK = lib.WORK
ROOT = lib.ROOT
LIFETIME_ORACLE = WORK / "scripts" / "internal" / "lifetime_oracle.py"
QUOTA_MODEL_ORACLE = WORK / "scripts" / "internal" / "quota_model_oracle.py"
STATE_SCRIPT = WORK / "scripts" / "internal" / "state_explore.py"
STATE_UPSTREAM = WORK / "inputs" / "frozen" / "state"
STATE_OUTPUT_FILES = {
    "exploration.json": "exploration.json",
    "regression-traces.json": "regression-traces.json",
    "exploration.txt": "exploration.txt",
    "minimal-traces.txt": "minimal-traces.txt",
    "denial-poststate.txt": "denial-poststate.txt",
    "stale-handle.txt": "stale-handle.txt",
}


def load_module(name: str, path: Path):
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"oracle: missing/symlink input {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"oracle: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def build_state(out_dir: Path) -> dict:
    state_dir = out_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    if STATE_SCRIPT.is_symlink() or not STATE_SCRIPT.is_file():
        raise SystemExit(f"oracle: missing/symlink frozen state explorer {STATE_SCRIPT}")
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(STATE_SCRIPT),
            "--out-dir",
            str(state_dir),
            "--evidence-dir",
            str(state_dir),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"oracle: frozen state explorer exited {proc.returncode}: {proc.stderr[:400]}"
        )
    for generated, upstream_name in sorted(STATE_OUTPUT_FILES.items()):
        gen_path = state_dir / generated
        upstream_path = STATE_UPSTREAM / upstream_name
        if gen_path.is_symlink() or not gen_path.is_file():
            raise SystemExit(f"oracle: state output missing/symlink {generated}")
        if upstream_path.is_symlink() or not upstream_path.is_file():
            raise SystemExit(f"oracle: frozen state upstream missing/symlink {upstream_path}")
        if gen_path.read_bytes() != upstream_path.read_bytes():
            raise SystemExit(
                f"oracle: regenerated state output differs from frozen upstream: {generated}"
            )
    exploration = math_json(state_dir / "exploration.json")
    regression = math_json(state_dir / "regression-traces.json")
    expected = lib.load_outcomes()
    state_policy = expected.get("state_transcript_comparison", {})

    safety = exploration["safety_totals"]
    if safety.get("issues") != 0:
        raise SystemExit(f"oracle: state exploration issues={safety.get('issues')}")
    if not (
        safety.get("poststate_checks", 0) > 0
        and safety.get("audit_checks", 0) > 0
        and safety.get("stale_handle_probes", 0) > 0
    ):
        raise SystemExit(f"oracle: state exploration safety totals vacuous: {safety}")
    if len(exploration.get("seeds", [])) != 7:
        raise SystemExit("oracle: state exploration seed count != 7")
    pair_traces = exploration.get("minimal_pair_traces", [])
    host_only_pairs = [
        item
        for item in pair_traces
        if set(item.get("pair", [])).issubset({"published_host", "ready_host", "quota_host"})
    ]
    guest_pairs = [
        item
        for item in pair_traces
        if "ready_guest" in item.get("pair", []) or "quota_guest" in item.get("pair", [])
    ]
    if host_only_pairs or not guest_pairs:
        raise SystemExit(
            f"oracle: state divergence bounds vacuous host_only={len(host_only_pairs)} guest={len(guest_pairs)}"
        )
    trace_ids = state_policy.get("required_traces", [])
    if trace_ids != sorted(regression.get("traces", {})):
        raise SystemExit("oracle: state regression trace IDs differ from policy")
    traces_summary: dict[str, dict] = {}
    for tid in trace_ids:
        trace = regression["traces"][tid]
        variants = state_policy["required_variants"]
        host = state_policy["host_variants"]
        ready_guest, quota_guest = state_policy["guest_variants"]
        runs = {v: trace["variants"][v] for v in variants}
        host_identical = all(
            runs[v]["steps"] == runs[host[0]]["steps"]
            and runs[v]["counters"] == runs[host[0]]["counters"]
            and runs[v]["final_observation"] == runs[host[0]]["final_observation"]
            for v in host
        )
        if not host_identical:
            raise SystemExit(f"oracle: {tid} host parity broken")
        for v in variants:
            if runs[v].get("issues"):
                raise SystemExit(f"oracle: {tid}/{v} model issues present")
            if not all(step.get("denial_poststate_ok") is True for step in runs[v]["steps"]):
                raise SystemExit(f"oracle: {tid}/{v} denial_poststate_ok false")
            if runs[v]["final_observation"].get("audit") != []:
                raise SystemExit(f"oracle: {tid}/{v} final audit not clean")
            if len(runs[v]["steps"]) <= 0:
                raise SystemExit(f"oracle: {tid}/{v} has zero steps")
        if len(trace.get("actions", [])) != len(runs[variants[0]]["steps"]):
            raise SystemExit(f"oracle: {tid} actions/steps length mismatch")
        diff_indices = [
            index
            for index, (left, right) in enumerate(
                zip(runs[ready_guest]["steps"], runs[quota_guest]["steps"])
            )
            if left != right
        ]
        expected_count = state_policy.get("expected_guest_difference_counts", {}).get(tid)
        if len(diff_indices) != expected_count:
            raise SystemExit(
                f"oracle: {tid} guest difference count {len(diff_indices)} != expected {expected_count}"
            )
        expected_indices = sorted(
            int(k) for k in state_policy.get("difference_classes", {}).get(tid, {})
        )
        if diff_indices != expected_indices:
            raise SystemExit(
                f"oracle: {tid} guest difference indices {diff_indices} != policy {expected_indices}"
            )
        traces_summary[tid] = {
            "step_count": len(runs[variants[0]]["steps"]),
            "actions_count": len(trace.get("actions", [])),
            "host_variants_identical": host_identical,
            "guest_variants_identical": diff_indices == [],
            "guest_difference_count": len(diff_indices),
            "guest_difference_indices": diff_indices,
            "safety_issues": sum(len(runs[v]["issues"]) for v in variants),
            "denial_poststate_all_ok": all(
                step.get("denial_poststate_ok") is True
                for v in variants
                for step in runs[v]["steps"]
            ),
            "final_audits_clean": all(
                runs[v]["final_observation"].get("audit") == [] for v in variants
            ),
        }
    curated = exploration.get("curated_traces", {})
    return {
        "scope": "packaged frozen state-model explorer regenerated deterministically inside this lane; Python model only, not Blood/QEMU evidence",
        "variants": exploration["variants"],
        "safety_totals": safety,
        "seed_count": len(exploration.get("seeds", [])),
        "minimal_pair_traces_count": len(pair_traces),
        "host_only_pair_traces": len(host_only_pairs),
        "guest_pair_traces": len(guest_pairs),
        "curated_trace_ids": sorted(curated),
        "traces": traces_summary,
        "upstream_byte_parity_files": sorted(STATE_OUTPUT_FILES),
    }


def math_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def build(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    lifetime_dir = out_dir / "lifetime"
    lifetime_dir.mkdir(parents=True, exist_ok=True)

    lifetime = load_module("_team_authority_lifetime_oracle", LIFETIME_ORACLE)
    lifetime.EVIDENCE = lifetime_dir
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        rc = lifetime.main()
    if rc != 0:
        raise SystemExit(f"oracle: lifetime oracle exited {rc}")

    quota = load_module("_team_quota_release_model_oracle", QUOTA_MODEL_ORACLE)
    quota_lines = quota.run_fixtures()
    quota_text = "\n".join(
        quota_lines
        + [
            "SCOPE lightweight Python model oracle only; not Blood compiler/VM/native or boot verification",
        ]
    ) + "\n"
    (out_dir / "quota-model.txt").write_text(quota_text, encoding="utf-8")

    state_summary = build_state(out_dir)

    transcripts = json.loads((lifetime_dir / "transcripts.json").read_text(encoding="utf-8"))
    incompat = json.loads((lifetime_dir / "incompatibilities.json").read_text(encoding="utf-8"))
    exhaustion = json.loads((lifetime_dir / "exhaustion-expectations.json").read_text(encoding="utf-8"))
    comp = lib.load_manifest()
    expected = lib.load_outcomes()
    transcript_policy = expected.get("transcript_comparison", {})

    scenarios: dict[str, dict] = {}
    total_guest_diffs = 0
    for scenario in sorted(transcripts["scenarios"]):
        runs = transcripts["scenarios"][scenario]["runs"]
        digests = {
            variant: lib.canonical_json_sha(runs[variant])
            for variant in sorted(runs)
        }
        host_identical = (
            digests.get("published_host") == digests.get("ready_host") == digests.get("quota_host")
        )
        guest_identical = digests.get("ready_guest") == digests.get("quota_guest")
        if not host_identical:
            raise SystemExit(f"oracle: {scenario} host parity broken")
        if guest_identical:
            raise SystemExit(f"oracle: {scenario} guest variants vacuous/identical")
        ready_steps = runs["ready_guest"].get("steps", [])
        quota_steps = runs["quota_guest"].get("steps", [])
        if not ready_steps or len(ready_steps) != len(quota_steps):
            raise SystemExit(f"oracle: {scenario} missing/mismatched guest steps")
        diff_labels = [
            left.get("label")
            for left, right in zip(ready_steps, quota_steps)
            if left != right
        ]
        if not diff_labels:
            raise SystemExit(f"oracle: {scenario} has no guest differences (vacuous)")
        diff_policy = transcript_policy.get("difference_classes", {}).get(scenario, {})
        unclassified = [label for label in diff_labels if label not in diff_policy]
        if unclassified:
            raise SystemExit(f"oracle: {scenario} unclassified guest differences {unclassified}")
        total_guest_diffs += len(diff_labels)
        scenarios[scenario] = {
            "run_sha256": digests,
            "host_variants_identical": host_identical,
            "guest_variants_identical": guest_identical,
            "step_counts": {
                variant: len(runs[variant].get("steps", []))
                for variant in sorted(runs)
            },
            "final_audits_clean": all(
                runs[variant].get("final_audit") == [] for variant in sorted(runs)
            ),
            "guest_difference_labels": diff_labels,
            "guest_difference_count": len(diff_labels),
            "all_guest_differences_classified": True,
            "summaries": {
                variant: runs[variant].get("summary")
                for variant in sorted(runs)
            },
        }
    if total_guest_diffs <= 0:
        raise SystemExit("oracle: no classified guest transcript differences")
    if not all(data["final_audits_clean"] for data in scenarios.values()):
        raise SystemExit("oracle: transcript scenario audit not clean")

    package_mapping = {
        variant["name"]: list(variant["compatible_lifetime_variants"])
        for variant in comp["variants"]
    }
    outcome_class_by_id = {
        item["id"]: item["classification"]
        for item in expected.get("incompatibility_classes", [])
    }
    incompat_classes = []
    for item in incompat["classes"]:
        incompat_classes.append(
            {
                "id": item["id"],
                "class": item["class"],
                "severity": item["severity"],
                "expected_classification": outcome_class_by_id.get(item["id"], "unclassified"),
                "variants": item.get("variants", []),
            }
        )

    document = {
        "schema": lib.ORACLE_SCHEMA,
        "scope": "deterministic Python source-model oracle over published host inputs plus packaged ready/quota deltas, lifetime fixtures, and packaged frozen state exploration; not Blood compiler/VM/native/QEMU/boot evidence",
        "input_sha256": lib.collect_inputs(comp),
        "lifetime_oracle_input_sha256": transcripts.get("input_sha256", {}),
        "package_to_lifetime_variants": package_mapping,
        "scenarios": scenarios,
        "total_guest_differences": total_guest_diffs,
        "incompatibility_classes": incompat_classes,
        "exhaustion_policy_keys": sorted(exhaustion.get("expectations", {}).get("policy_specific_expectations", {})),
        "quota_model_lines": quota_lines,
        "state_exploration": state_summary,
    }
    lib.write_json(out_dir / "oracle.json", document)
    return document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(lib.EVIDENCE / "oracle"))
    args = parser.parse_args()
    out_dir = Path(args.out)
    if out_dir.is_symlink():
        print("oracle: refusing symlinked output directory", file=sys.stderr)
        return 2
    resolved = out_dir.resolve()
    work_resolved = WORK.resolve()
    try:
        rel = resolved.relative_to(work_resolved)
    except ValueError:
        print("oracle: output must stay inside this lane", file=sys.stderr)
        return 2
    if rel.parts and rel.parts[0] == ".bloodos":
        print("oracle: output must stay inside this lane", file=sys.stderr)
        return 2
    build(resolved)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
