#!/usr/bin/env python3
"""Differential state-trace comparison for the reconciled comparison lane.

Consumes the packaged frozen state-model regression traces regenerated
inside this lane, checks deterministic per-trace results, actions, order,
denial-poststate checks, audits, counters/final-observation hashes, host parity,
and classified ready-vs-quota typed differences for DT-1..DT-6. Runs
deliberate mutation cases that must be rejected. Python/model/static evidence
only; no compiler, VM/native run, QEMU, scope, or host scratch.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402

WORK = lib.WORK
ROOT = lib.ROOT
EVIDENCE = lib.EVIDENCE
FIXTURES = lib.FIXTURES
TRANSCRIPTS_REL = "verification/sessions/bounded-storage/evidence/oracle/state/regression-traces.json"
TRANSCRIPTS_PATH = ROOT / TRANSCRIPTS_REL
EXPECTATIONS_REL = "fixtures/state-transcript-expectations.json"
EXPECTATIONS_PATH = WORK / EXPECTATIONS_REL
REPORT_PATH = EVIDENCE / "state-transcript-comparison.json"
TEXT_PATH = EVIDENCE / "state-transcript-comparison.txt"
MODEL_REL = "scripts/internal/state_model.py"

POLICY_SCHEMA = "bloodos.verification.sessions.bounded-storage.state-transcript-policy.v1"
EXPECTATIONS_SCHEMA = "bloodos.verification.sessions.bounded-storage.state-transcript-expectations.v1"
REPORT_SCHEMA = "bloodos.verification.sessions.bounded-storage.state-transcript-comparison.v1"
IC_IDS = {f"IC-{i}" for i in range(1, 9)}


class ExpectationBuildError(ValueError):
    pass


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def load_policy(expected: dict) -> dict:
    policy = expected.get("state_transcript_comparison")
    if not isinstance(policy, dict):
        raise ValueError("expected-outcomes missing state_transcript_comparison policy")
    if policy.get("schema") != POLICY_SCHEMA:
        raise ValueError(f"state transcript policy schema mismatch: {policy.get('schema')!r}")
    return policy


def failure_names() -> set[str]:
    path = WORK / MODEL_REL
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing/symlink state model {MODEL_REL}")
    text = path.read_text(encoding="utf-8")
    match = re.search(r"FAILURES\s*=\s*\{(.*?)\n\}", text, re.DOTALL)
    if not match:
        raise ValueError("cannot parse FAILURES from frozen state model")
    return set(re.findall(r'"([A-Z][A-Za-z0-9]*)"', match.group(1)))


def validate_result(result, label: str) -> None:
    if not isinstance(result, dict):
        raise ExpectationBuildError(f"{label}: result is not an object")
    status = result.get("status")
    if status == "ok":
        if set(result) != {"status", "value"}:
            raise ExpectationBuildError(f"{label}: ok result must be status/value")
    elif status == "err":
        if set(result) != {"status", "error"} or not isinstance(result.get("error"), str):
            raise ExpectationBuildError(f"{label}: err result must be status/error string")
    else:
        raise ExpectationBuildError(f"{label}: invalid result status {status!r}")


def result_descriptor(result: dict) -> str:
    if result.get("status") == "ok":
        return "ok:" + canonical(result.get("value"))
    return "error:" + str(result.get("error"))


def build_expectations(transcripts: dict, policy: dict, source_sha256: str) -> dict:
    if not isinstance(transcripts, dict) or not isinstance(transcripts.get("traces"), dict):
        raise ExpectationBuildError("transcripts missing traces object")
    traces_in = transcripts["traces"]
    required_traces = list(policy["required_traces"])
    variants = list(policy["required_variants"])
    host_variants = list(policy["host_variants"])
    guest_variants = list(policy["guest_variants"])
    columns = list(policy["summary_columns"])
    if set(traces_in) != set(required_traces):
        raise ExpectationBuildError(
            f"trace set mismatch: {sorted(traces_in)} != {sorted(required_traces)}"
        )
    if set(host_variants) | set(guest_variants) != set(variants):
        raise ExpectationBuildError("host/guest variant split does not cover required variants")
    if set(host_variants) & set(guest_variants):
        raise ExpectationBuildError("host/guest variants overlap")
    if len(guest_variants) != 2:
        raise ExpectationBuildError("exactly two guest variants required")
    traces_out: dict[str, dict] = {}
    for tid in required_traces:
        trace = traces_in[tid]
        if not isinstance(trace, dict):
            raise ExpectationBuildError(f"{tid}: trace is not an object")
        if trace.get("id") != tid:
            raise ExpectationBuildError(f"{tid}: id mismatch")
        config = trace.get("config")
        if not isinstance(config, dict):
            raise ExpectationBuildError(f"{tid}: config missing")
        actions = trace.get("actions")
        if not isinstance(actions, list) or not actions:
            raise ExpectationBuildError(f"{tid}: actions missing/empty")
        variants_in = trace.get("variants")
        if not isinstance(variants_in, dict) or set(variants_in) != set(variants):
            raise ExpectationBuildError(f"{tid}: variant set mismatch")
        outcomes: dict[str, list] = {}
        denial_flags: dict[str, list] = {}
        counters: dict[str, dict] = {}
        audits: dict[str, list] = {}
        final_hashes: dict[str, str] = {}
        for variant in variants:
            run = variants_in[variant]
            if not isinstance(run, dict):
                raise ExpectationBuildError(f"{tid}/{variant}: run not object")
            if run.get("issues") != []:
                raise ExpectationBuildError(f"{tid}/{variant}: model issues present")
            steps = run.get("steps")
            if not isinstance(steps, list) or len(steps) != len(actions):
                raise ExpectationBuildError(f"{tid}/{variant}: steps length mismatch")
            results: list[dict] = []
            flags: list[bool] = []
            for index, step in enumerate(steps):
                if not isinstance(step, dict):
                    raise ExpectationBuildError(f"{tid}/{variant}/{index}: step not object")
                if step.get("action") != actions[index]:
                    raise ExpectationBuildError(f"{tid}/{variant}/{index}: step action mismatch")
                if step.get("denial_poststate_ok") is not True:
                    raise ExpectationBuildError(f"{tid}/{variant}/{index}: denial poststate not ok")
                result = step.get("result")
                validate_result(result, f"{tid}/{variant}/{index}")
                results.append(copy.deepcopy(result))
                flags.append(True)
            outcomes[variant] = results
            denial_flags[variant] = flags
            run_counters = run.get("counters")
            if not isinstance(run_counters, dict) or set(run_counters) != set(columns):
                raise ExpectationBuildError(f"{tid}/{variant}: counters keys mismatch")
            for key, value in run_counters.items():
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ExpectationBuildError(f"{tid}/{variant}: bad counter {key}")
            counters[variant] = copy.deepcopy(run_counters)
            final = run.get("final_observation")
            if not isinstance(final, dict):
                raise ExpectationBuildError(f"{tid}/{variant}: final_observation missing")
            audit = final.get("audit")
            if not isinstance(audit, list):
                raise ExpectationBuildError(f"{tid}/{variant}: audit missing")
            audits[variant] = copy.deepcopy(audit)
            final_hashes[variant] = lib.canonical_json_sha(final)
        host_identical = all(
            outcomes[v] == outcomes[host_variants[0]]
            and denial_flags[v] == denial_flags[host_variants[0]]
            and counters[v] == counters[host_variants[0]]
            and audits[v] == audits[host_variants[0]]
            and final_hashes[v] == final_hashes[host_variants[0]]
            for v in host_variants
        )
        if not host_identical:
            raise ExpectationBuildError(f"{tid}: host parity broken")
        parity = policy.get("trace_classifications", {}).get(tid)
        if parity not in ("all_variants_expected_parity_fail_closed", "expected_semantic_divergence_fail_closed", "incompatible_policy_do_not_merge"):
            raise ExpectationBuildError(f"{tid}: missing/unknown trace classification")
        if parity == "all_variants_expected_parity_fail_closed":
            all_identical = all(
                outcomes[v] == outcomes[variants[0]]
                and denial_flags[v] == denial_flags[variants[0]]
                and counters[v] == counters[variants[0]]
                and audits[v] == audits[variants[0]]
                and final_hashes[v] == final_hashes[variants[0]]
                for v in variants
            )
            if not all_identical:
                raise ExpectationBuildError(f"{tid}: declared parity trace differs across variants")
        ready_guest, quota_guest = guest_variants
        diff_map = policy.get("difference_classes", {}).get(tid, {})
        if not isinstance(diff_map, dict):
            raise ExpectationBuildError(f"{tid}: difference_classes must be an object")
        diffs = []
        observed: dict[int, tuple[str, str]] = {}
        for index, action in enumerate(actions):
            left = outcomes[ready_guest][index]
            right = outcomes[quota_guest][index]
            if canonical(left) == canonical(right):
                continue
            observed[index] = (result_descriptor(left), result_descriptor(right))
            key = str(index)
            if key not in diff_map:
                raise ExpectationBuildError(f"{tid}/{index}: unclassified guest difference")
            ic = diff_map[key]
            if ic not in IC_IDS:
                raise ExpectationBuildError(f"{tid}/{index}: unknown IC {ic!r}")
            diffs.append(
                {
                    "index": index,
                    "ic": ic,
                    "op": action.get("op") if isinstance(action, dict) else None,
                    "ready": observed[index][0],
                    "quota": observed[index][1],
                }
            )
        expected_indices = {int(k) for k in diff_map}
        if set(observed) != expected_indices:
            raise ExpectationBuildError(
                f"{tid}: observed diff indices {sorted(observed)} != policy {sorted(expected_indices)}"
            )
        expected_count = policy.get("expected_guest_difference_counts", {}).get(tid)
        if len(diffs) != expected_count:
            raise ExpectationBuildError(
                f"{tid}: diff count {len(diffs)} != expected {expected_count}"
            )
        traces_out[tid] = {
            "name": trace.get("name"),
            "config": config,
            "actions": actions,
            "step_count": len(actions),
            "classification": parity,
            "outcomes": outcomes,
            "denial_poststate_ok": denial_flags,
            "counters": counters,
            "final_audits": audits,
            "final_observation_sha256": final_hashes,
            "host_parity": host_identical,
            "guest_parity": not diffs,
            "guest_differences": diffs,
        }
    return {
        "schema": EXPECTATIONS_SCHEMA,
        "scope": (
            "generated deterministic golden snapshot of packaged frozen state-model "
            "regression traces DT-1..DT-6 results, counters, audits, final-observation "
            "hashes, and classified guest policy differences; Python model evidence only"
        ),
        "source": TRANSCRIPTS_REL,
        "source_sha256": source_sha256,
        "summary_columns": columns,
        "host_variants": host_variants,
        "guest_variants": guest_variants,
        "required_traces": required_traces,
        "required_variants": variants,
        "traces": traces_out,
    }


def compare_documents(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    failures_known: set[str],
) -> list[str]:
    failures: list[str] = []
    if not isinstance(expectations, dict) or expectations.get("schema") != EXPECTATIONS_SCHEMA:
        return [
            f"schema_mismatch: expectations schema {expectations.get('schema') if isinstance(expectations, dict) else None!r}"
        ]
    for key in (
        "summary_columns",
        "host_variants",
        "guest_variants",
        "required_traces",
        "required_variants",
    ):
        if expectations.get(key) != policy.get(key):
            failures.append(f"stale_expectations_policy: {key} differs")
    if not isinstance(transcripts, dict) or not isinstance(transcripts.get("traces"), dict):
        return failures + ["malformed_transcript: missing traces object"]
    traces_in = transcripts["traces"]
    required_traces = list(policy["required_traces"])
    required_variants = list(policy["required_variants"])
    host_variants = list(policy["host_variants"])
    guest_variants = list(policy["guest_variants"])
    columns = list(policy["summary_columns"])
    for tid in required_traces:
        if tid not in traces_in:
            failures.append(f"missing_trace:{tid}")
    for tid in sorted(set(traces_in) - set(required_traces)):
        failures.append(f"unexpected_trace:{tid}")
    exp_traces = expectations.get("traces", {})
    for tid in required_traces:
        if tid not in traces_in:
            continue
        exp = exp_traces.get(tid)
        if not isinstance(exp, dict):
            failures.append(f"expectations_mismatch:{tid}: golden trace missing")
            continue
        trace = traces_in[tid]
        if not isinstance(trace, dict):
            failures.append(f"malformed_transcript:{tid}")
            continue
        exp_config = exp.get("config")
        if canonical(trace.get("config")) != canonical(exp_config):
            failures.append(f"config_mismatch:{tid}")
        exp_actions = exp.get("actions")
        actions = trace.get("actions")
        if not isinstance(actions, list) or not actions:
            failures.append(f"malformed_actions:{tid}")
            continue
        if canonical(actions) != canonical(exp_actions):
            failures.append(f"actions_mismatch:{tid}")
        variants_in = trace.get("variants")
        if not isinstance(variants_in, dict):
            failures.append(f"malformed_transcript:{tid}: variants missing")
            continue
        for variant in required_variants:
            if variant not in variants_in:
                failures.append(f"missing_variant:{tid}/{variant}")
        for variant in sorted(set(variants_in) - set(required_variants)):
            failures.append(f"unexpected_variant:{tid}/{variant}")
        outcomes: dict[str, list[dict]] = {}
        denial_flags: dict[str, list[bool]] = {}
        counters_db: dict[str, dict] = {}
        audits_db: dict[str, list] = {}
        final_hashes_db: dict[str, str] = {}
        for variant in required_variants:
            run = variants_in.get(variant)
            if not isinstance(run, dict):
                continue
            if run.get("issues") != []:
                failures.append(f"issues_present:{tid}/{variant}:{run.get('issues')!r}")
            steps = run.get("steps")
            if not isinstance(steps, list):
                failures.append(f"malformed_transcript:{tid}/{variant}: steps missing")
                continue
            if len(steps) != len(actions):
                failures.append(
                    f"step_sequence_mismatch:{tid}/{variant}: expected {len(actions)} steps, observed {len(steps)}"
                )
                continue
            results: list[dict] = []
            flags: list[bool] = []
            malformed = False
            for index, step in enumerate(steps):
                if not isinstance(step, dict) or step.get("action") != actions[index]:
                    failures.append(f"step_sequence_mismatch:{tid}/{variant}:{index}")
                    malformed = True
                    break
                if not isinstance(step.get("denial_poststate_ok"), bool):
                    failures.append(f"malformed_step:{tid}/{variant}/{index}: denial flag")
                    malformed = True
                    break
                flags.append(step["denial_poststate_ok"])
                if step["denial_poststate_ok"] is not True:
                    failures.append(f"denial_poststate_violation:{tid}/{variant}/{index}")
                result = step.get("result")
                try:
                    validate_result(result, f"{tid}/{variant}/{index}")
                except ExpectationBuildError as exc:
                    failures.append(f"malformed_step:{tid}/{variant}/{index}:{exc}")
                    malformed = True
                    break
                if result.get("status") == "err" and result.get("error") not in failures_known:
                    failures.append(
                        f"untyped_failure:{tid}/{variant}/{index}:{result.get('error')}"
                    )
                results.append(result)
            if malformed:
                continue
            outcomes[variant] = results
            denial_flags[variant] = flags
            exp_outcomes = exp.get("outcomes", {}).get(variant)
            if not isinstance(exp_outcomes, list) or len(exp_outcomes) != len(results):
                failures.append(f"expectations_mismatch:{tid}/{variant}: outcomes shape")
            else:
                for index, (actual, expected) in enumerate(zip(results, exp_outcomes)):
                    if canonical(actual) != canonical(expected):
                        failures.append(f"golden_outcome_mismatch:{tid}/{variant}/{index}")
                        if expected.get("status") == "err" and actual.get("status") == "ok":
                            failures.append(f"unexpected_success:{tid}/{variant}/{index}")
                        if expected.get("status") == "ok" and actual.get("status") == "err":
                            failures.append(f"unexpected_denial:{tid}/{variant}/{index}")
            exp_flags = exp.get("denial_poststate_ok", {}).get(variant)
            if flags != exp_flags:
                failures.append(f"poststate_mismatch:{tid}/{variant}/denial_flags")
            run_counters = run.get("counters")
            if not isinstance(run_counters, dict) or set(run_counters) != set(columns):
                failures.append(f"malformed_poststate:{tid}/{variant}")
            else:
                counters_db[variant] = run_counters
                exp_counters = exp.get("counters", {}).get(variant)
                if run_counters != exp_counters:
                    failures.append(f"poststate_mismatch:{tid}/{variant}/counters")
                for key, value in run_counters.items():
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        failures.append(f"malformed_poststate:{tid}/{variant}/{key}")
                tombstones = run_counters.get("tombstones")
                if variant == "quota_guest":
                    if not isinstance(tombstones, int) or not (0 <= tombstones <= 8):
                        failures.append(
                            f"policy_poststate_violation:{tid}/{variant}/tombstones:{tombstones}"
                        )
                elif tombstones != 0:
                    failures.append(
                        f"policy_poststate_violation:{tid}/{variant}/tombstones:{tombstones}"
                    )
            final = run.get("final_observation")
            if not isinstance(final, dict):
                failures.append(f"malformed_poststate:{tid}/{variant}/final_observation")
            else:
                audit = final.get("audit")
                if not isinstance(audit, list):
                    failures.append(f"malformed_audit:{tid}/{variant}")
                else:
                    audits_db[variant] = audit
                    if audit != []:
                        failures.append(f"audit_not_clean:{tid}/{variant}")
                    exp_audit = exp.get("final_audits", {}).get(variant)
                    if exp_audit is not None and canonical(audit) != canonical(exp_audit):
                        failures.append(f"golden_audit_mismatch:{tid}/{variant}")
                final_hash = lib.canonical_json_sha(final)
                final_hashes_db[variant] = final_hash
                exp_hash = exp.get("final_observation_sha256", {}).get(variant)
                if final_hash != exp_hash:
                    failures.append(f"poststate_mismatch:{tid}/{variant}/final_observation")
        # Host parity across config/actions/results/flags/counters/audits/final hash.
        available_hosts = [
            v
            for v in host_variants
            if v in outcomes and v in counters_db and v in audits_db
        ]
        if len(available_hosts) == len(host_variants) and available_hosts:
            base = available_hosts[0]
            for other in available_hosts[1:]:
                if canonical(outcomes[other]) != canonical(outcomes[base]):
                    failures.append(f"host_parity_mismatch:{tid}/{other}:outcomes")
                if denial_flags[other] != denial_flags[base]:
                    failures.append(f"host_parity_mismatch:{tid}/{other}:denial")
                if canonical(counters_db[other]) != canonical(counters_db[base]):
                    failures.append(f"host_parity_mismatch:{tid}/{other}:counters")
                if canonical(audits_db[other]) != canonical(audits_db[base]):
                    failures.append(f"host_parity_mismatch:{tid}/{other}:audit")
                if final_hashes_db.get(other) != final_hashes_db.get(base):
                    failures.append(f"host_parity_mismatch:{tid}/{other}:final_observation")
        ready_guest, quota_guest = guest_variants
        if ready_guest in outcomes and quota_guest in outcomes:
            actual_diffs: dict[int, tuple[str, str]] = {}
            for index in range(len(actions)):
                left = outcomes[ready_guest][index]
                right = outcomes[quota_guest][index]
                if canonical(left) != canonical(right):
                    actual_diffs[index] = (
                        result_descriptor(left),
                        result_descriptor(right),
                    )
            exp_diffs = exp.get("guest_differences", [])
            exp_by_index = {
                item["index"]: item
                for item in exp_diffs
                if isinstance(item, dict) and isinstance(item.get("index"), int)
            }
            for index, item in sorted(exp_by_index.items()):
                ic = item.get("ic")
                if ic not in IC_IDS:
                    failures.append(f"unclassified_difference:{tid}/{index}:{ic}")
                policy_ic = policy.get("difference_classes", {}).get(tid, {}).get(str(index))
                if policy_ic != ic:
                    failures.append(
                        f"unclassified_difference:{tid}/{index}:policy={policy_ic}!={ic}"
                    )
                if index not in actual_diffs:
                    failures.append(f"missing_typed_difference:{tid}/{index}")
                    continue
                if actual_diffs[index] != (item.get("ready"), item.get("quota")):
                    failures.append(
                        f"typed_difference_mismatch:{tid}/{index}:"
                        f"{actual_diffs[index][0]}|{actual_diffs[index][1]} != "
                        f"{item.get('ready')}|{item.get('quota')}"
                    )
            for index in sorted(set(actual_diffs) - set(exp_by_index)):
                failures.append(f"unexpected_typed_difference:{tid}/{index}")
            # Declared parity traces must have identical guest outcomes too.
            if exp.get("guest_parity") is True:
                if actual_diffs:
                    failures.append(f"parity_trace_guest_difference:{tid}")
                if (
                    canonical(outcomes[ready_guest]) != canonical(outcomes[quota_guest])
                    or denial_flags.get(ready_guest) != denial_flags.get(quota_guest)
                    or canonical(counters_db.get(ready_guest))
                    != canonical(counters_db.get(quota_guest))
                    or canonical(audits_db.get(ready_guest))
                    != canonical(audits_db.get(quota_guest))
                    or final_hashes_db.get(ready_guest)
                    != final_hashes_db.get(quota_guest)
                ):
                    failures.append(f"parity_trace_guest_difference:{tid}:state")
    # Ensure parity/divergence classification matches expectations and policy.
    for tid in required_traces:
        exp = exp_traces.get(tid, {})
        classification = policy.get("trace_classifications", {}).get(tid)
        if exp.get("classification") != classification:
            failures.append(f"stale_expectations_policy:{tid}:classification")
        if classification == "all_variants_expected_parity_fail_closed":
            if exp.get("guest_parity") is not True or exp.get("guest_differences"):
                failures.append(f"expectations_mismatch:{tid}:parity_not_clean")
        elif classification in (
            "expected_semantic_divergence_fail_closed",
            "incompatible_policy_do_not_merge",
        ):
            if exp.get("guest_parity") is not False or not exp.get("guest_differences"):
                failures.append(f"expectations_mismatch:{tid}:divergence_missing")
    return failures


def check_expectations_fresh(
    transcripts: dict, expectations: dict, policy: dict, source_sha256: str
) -> list[str]:
    try:
        rebuilt = build_expectations(transcripts, policy, source_sha256)
    except ExpectationBuildError as exc:
        return [f"expectations_build_error:{exc}"]
    if canonical(rebuilt) != canonical(expectations):
        return ["expectations_mismatch: fixture differs from regenerated pinned expectations"]
    return []


def mutation_cases(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    failures_known: set[str],
) -> list[dict]:
    def run_case(name: str, expected_codes: list[str], mutate) -> dict:
        mutated = copy.deepcopy(transcripts)
        mutate(mutated)
        failures = compare_documents(mutated, expectations, policy, failures_known)
        rejected = any(
            failure.startswith(tuple(code + ":" for code in expected_codes))
            or failure in expected_codes
            for failure in failures
        )
        return {
            "name": name,
            "expected_codes": expected_codes,
            "rejected": rejected,
            "failures": failures[:8],
        }

    def trace_step(doc, tid, variant, index):
        return doc["traces"][tid]["variants"][variant]["steps"][index]

    def m_host_result(doc):
        step = trace_step(doc, "DT-1", "published_host", 23)
        step["result"] = {"status": "err", "error": "AccessDenied"}

    def m_host_counters(doc):
        doc["traces"]["DT-1"]["variants"]["ready_host"]["counters"]["next_cap"] += 1

    def m_guest_counters(doc):
        doc["traces"]["DT-5"]["variants"]["quota_guest"]["counters"]["session_records"] += 1

    def m_audit(doc):
        doc["traces"]["DT-2"]["variants"]["quota_guest"]["final_observation"]["audit"] = [
            {"violation": "CapabilityStaleDisplay"}
        ]

    def m_denial_flag(doc):
        trace_step(doc, "DT-3", "ready_guest", 25)["denial_poststate_ok"] = False

    def m_safety_issue(doc):
        doc["traces"]["DT-5"]["variants"]["published_host"]["issues"].append(
            "simulated safety issue"
        )

    def m_collapse_policy(doc):
        left = trace_step(doc, "DT-1", "ready_guest", 23)["result"]
        trace_step(doc, "DT-1", "quota_guest", 23)["result"] = copy.deepcopy(left)

    def m_typed_difference(doc):
        trace_step(doc, "DT-2", "quota_guest", 48)["result"] = {
            "status": "err",
            "error": "WrongHolder",
        }

    def m_unexpected_difference(doc):
        trace_step(doc, "DT-4", "quota_guest", 0)["result"] = {
            "status": "err",
            "error": "AccessDenied",
        }

    def m_unsafe_success(doc):
        trace_step(doc, "DT-1", "quota_guest", 23)["result"] = {
            "status": "ok",
            "value": 17,
        }

    def m_untyped_failure(doc):
        step = trace_step(doc, "DT-3", "quota_guest", 25)
        step["result"] = {"status": "err", "error": "NotATypedFailure"}

    def m_step_dropped(doc):
        doc["traces"]["DT-3"]["variants"]["quota_guest"]["steps"].pop()

    def m_step_reordered(doc):
        steps = doc["traces"]["DT-2"]["variants"]["ready_guest"]["steps"]
        steps[0], steps[1] = steps[1], steps[0]

    def m_missing_variant(doc):
        del doc["traces"]["DT-6"]["variants"]["quota_host"]

    def m_missing_trace(doc):
        del doc["traces"]["DT-3"]

    def m_unexpected_trace(doc):
        doc["traces"]["DT-7"] = copy.deepcopy(doc["traces"]["DT-4"])
        doc["traces"]["DT-7"]["id"] = "DT-7"

    def m_config(doc):
        doc["traces"]["DT-5"]["config"]["max_sessions"] = 99

    def m_malformed_step(doc):
        trace_step(doc, "DT-6", "published_host", 0)["result"] = {"status": "bogus"}

    def m_malformed_denial(doc):
        trace_step(doc, "DT-5", "ready_host", 10)["denial_poststate_ok"] = "yes"

    def m_tombstone_violation(doc):
        doc["traces"]["DT-2"]["variants"]["ready_guest"]["counters"]["tombstones"] = 1

    cases = [
        ("trace_host_result_changed", ["host_parity_mismatch", "golden_outcome_mismatch"], m_host_result),
        ("trace_host_counters_changed", ["host_parity_mismatch", "poststate_mismatch"], m_host_counters),
        ("trace_guest_counters_changed", ["poststate_mismatch"], m_guest_counters),
        ("trace_audit_not_clean", ["audit_not_clean"], m_audit),
        ("trace_denial_poststate_false", ["denial_poststate_violation"], m_denial_flag),
        ("trace_safety_issue_present", ["issues_present"], m_safety_issue),
        ("trace_collapsed_policy_difference", ["missing_typed_difference", "golden_outcome_mismatch"], m_collapse_policy),
        ("trace_typed_difference_changed", ["typed_difference_mismatch"], m_typed_difference),
        ("trace_unexpected_guest_difference", ["unexpected_typed_difference", "parity_trace_guest_difference"], m_unexpected_difference),
        ("trace_unsafe_access_success", ["unexpected_success"], m_unsafe_success),
        ("trace_untyped_failure", ["untyped_failure"], m_untyped_failure),
        ("trace_step_dropped", ["step_sequence_mismatch"], m_step_dropped),
        ("trace_step_reordered", ["step_sequence_mismatch"], m_step_reordered),
        ("trace_missing_variant", ["missing_variant"], m_missing_variant),
        ("trace_missing_trace", ["missing_trace"], m_missing_trace),
        ("trace_unexpected_trace", ["unexpected_trace"], m_unexpected_trace),
        ("trace_config_changed", ["config_mismatch"], m_config),
        ("trace_malformed_step", ["malformed_step"], m_malformed_step),
        ("trace_malformed_denial_flag", ["malformed_step"], m_malformed_denial),
        ("trace_ready_tombstone_violation", ["policy_poststate_violation", "poststate_mismatch"], m_tombstone_violation),
    ]
    results = [run_case(name, codes, mutate) for name, codes, mutate in cases]

    tampered = copy.deepcopy(expectations)
    tampered["traces"]["DT-1"]["outcomes"]["published_host"][0]["value"] = 999
    tamper_failures = check_expectations_fresh(
        transcripts, tampered, policy, expectations.get("source_sha256", "")
    )
    results.append(
        {
            "name": "state_expectations_tampered",
            "expected_codes": ["expectations_mismatch"],
            "rejected": any(item.startswith("expectations_mismatch") for item in tamper_failures),
            "failures": tamper_failures[:8],
        }
    )
    stale_failures = check_expectations_fresh(
        transcripts, expectations, policy, "0" * 64
    )
    results.append(
        {
            "name": "state_expectations_stale_hash",
            "expected_codes": ["expectations_mismatch"],
            "rejected": any(item.startswith("expectations_mismatch") for item in stale_failures),
            "failures": stale_failures[:8],
        }
    )
    return results


def semantic_checks(transcripts: dict, policy: dict, expected_outcomes: dict) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    outcome_classes = expected_outcomes.get("outcome_classes", {})
    classifications = policy.get("trace_classifications", {})
    check(
        "state_trace_classifications_defined",
        set(classifications) == set(policy.get("required_traces", []))
        and all(value in outcome_classes for value in classifications.values()),
        str(classifications),
    )
    traces = transcripts.get("traces", {})
    all_features = True
    total_steps = 0
    total_diffs = 0
    for tid in policy.get("required_traces", []):
        trace = traces.get(tid, {})
        variants = trace.get("variants", {})
        step_counts = [len(variants.get(v, {}).get("steps", [])) for v in policy["required_variants"]]
        if not step_counts or min(step_counts) <= 0:
            all_features = False
        total_steps += min(step_counts) if step_counts else 0
        all_features = all_features and bool(trace.get("actions"))
        all_features = all_features and all(
            v.get("issues") == [] for v in variants.values()
        )
        all_features = all_features and all(
            all(step.get("denial_poststate_ok") is True for step in v.get("steps", []))
            for v in variants.values()
        )
        all_features = all_features and all(
            v.get("final_observation", {}).get("audit") == [] for v in variants.values()
        )
        total_diffs += len(
            [
                index
                for index, (left, right) in enumerate(
                    zip(
                        variants.get(policy["guest_variants"][0], {}).get("steps", []),
                        variants.get(policy["guest_variants"][1], {}).get("steps", []),
                    )
                )
                if left != right
            ]
        )
    check("state_traces_nonvacuous_steps_and_safety", all_features and total_steps > 0, f"steps={total_steps}")
    check(
        "state_guest_differences_nonvacuous",
        total_diffs == sum(policy.get("expected_guest_difference_counts", {}).values())
        and total_diffs > 0,
        f"diffs={total_diffs}",
    )
    policy_pairs = sorted(
        (tid, int(index), ic)
        for tid, mapping in policy.get("difference_classes", {}).items()
        if isinstance(mapping, dict)
        for index, ic in mapping.items()
    )
    check(
        "state_typed_difference_policy_known_ics",
        all(ic in IC_IDS for _, _, ic in policy_pairs) and bool(policy_pairs),
        f"{len(policy_pairs)} classified differences",
    )
    check(
        "state_host_and_parity_traces_declared",
        all(
            tid in classifications
            for tid in ("DT-4", "DT-6")
        )
        and all(classifications.get(tid) == "all_variants_expected_parity_fail_closed" for tid in ("DT-4", "DT-6")),
        "DT-4/DT-6 all-variant parity",
    )
    return checks


def build_report(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    expected_outcomes: dict,
    source_sha256: str,
) -> dict:
    failures_known = failure_names()
    freshness_failures = check_expectations_fresh(
        transcripts, expectations, policy, source_sha256
    )
    source_binding_failures = []
    if expectations.get("source_sha256") != source_sha256:
        source_binding_failures.append("stale_expectations: source_sha256 differs from transcripts")
    comparison_failures = compare_documents(
        transcripts, expectations, policy, failures_known
    )
    semantic = semantic_checks(transcripts, policy, expected_outcomes)
    mutations = mutation_cases(transcripts, expectations, policy, failures_known)
    trace_summary = {}
    for tid in policy["required_traces"]:
        exp = expectations.get("traces", {}).get(tid, {})
        diffs = exp.get("guest_differences", [])
        trace_summary[tid] = {
            "step_count": exp.get("step_count", 0),
            "actions_count": len(exp.get("actions", [])),
            "classification": exp.get("classification"),
            "guest_differences": len(diffs),
            "ics": sorted({item.get("ic") for item in diffs if item.get("ic")}),
            "host_parity": exp.get("host_parity"),
            "guest_parity": exp.get("guest_parity"),
        }
    failures = source_binding_failures + freshness_failures + comparison_failures
    checks = []
    for name, ok, detail in semantic:
        checks.append({"name": name, "ok": ok, "detail": detail})
    checks.append(
        {
            "name": "state_expectations_fresh_deterministic",
            "ok": not freshness_failures,
            "detail": "; ".join(freshness_failures),
        }
    )
    checks.append(
        {
            "name": "state_traces_exact_actions_results_order_audits_poststate",
            "ok": not comparison_failures,
            "detail": "; ".join(comparison_failures[:6]),
        }
    )
    for case in mutations:
        checks.append(
            {
                "name": f"mutation_rejected:{case['name']}",
                "ok": case["rejected"],
                "detail": "; ".join(case["failures"][:2]),
            }
        )
    status = (
        "PASS"
        if not failures and all(item["ok"] for item in checks)
        else "FAIL"
    )
    return {
        "schema": REPORT_SCHEMA,
        "scope": (
            "deterministic Python state-trace comparison and mutation tests over frozen "
            "packaged state-model regression traces DT-1..DT-6; not Blood "
            "compiler/VM/native/QEMU/boot evidence"
        ),
        "source": TRANSCRIPTS_REL,
        "source_sha256": source_sha256,
        "expectations_sha256": lib.sha256_file(EXPECTATIONS_PATH),
        "status": status,
        "trace_summary": trace_summary,
        "checks": checks,
        "failures": failures,
        "mutations": mutations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transcripts", default=str(TRANSCRIPTS_PATH))
    parser.add_argument("--expectations", default=str(EXPECTATIONS_PATH))
    parser.add_argument("--out", default=str(REPORT_PATH))
    parser.add_argument("--text", default=str(TEXT_PATH))
    args = parser.parse_args()
    transcripts_path = Path(args.transcripts)
    expectations_path = Path(args.expectations)
    out_path = Path(args.out)
    text_path = Path(args.text)
    for path, label in (
        (transcripts_path, "transcripts"),
        (expectations_path, "expectations"),
        (out_path, "report"),
        (text_path, "text report"),
    ):
        if path.is_symlink():
            print(f"compare_state_transcripts: refusing symlink {label}", file=sys.stderr)
            return 2
    try:
        transcripts = lib.load_json(transcripts_path)
        expectations = lib.load_json(expectations_path)
        expected_outcomes = lib.load_outcomes()
        policy = load_policy(expected_outcomes)
        source_sha = lib.sha256_file(transcripts_path)
        report = build_report(
            transcripts, expectations, policy, expected_outcomes, source_sha
        )
    except Exception as exc:  # noqa: BLE001
        print(f"compare_state_transcripts: FATAL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    lib.write_json(out_path, report)
    lines = [
        "verification/sessions/bounded-storage state-trace differential comparison",
        f"source={TRANSCRIPTS_REL} sha256={source_sha}",
        f"expectations={EXPECTATIONS_REL} sha256={report['expectations_sha256']}",
        "scope: frozen state-oracle Python model traces + static/model checks only; not Blood execution",
        "",
    ]
    for check in report["checks"]:
        lines.append(
            f"{'PASS' if check['ok'] else 'FAIL'} {check['name']}"
            + (f": {check['detail']}" if check["detail"] and not check["ok"] else "")
        )
    lines.append("")
    lines.append(
        f"traces={len(report['trace_summary'])} failures={len(report['failures'])}"
    )
    lines.append(
        "ALL STATE TRANSCRIPT CHECKS PASSED"
        if report["status"] == "PASS"
        else "STATE TRANSCRIPT CHECKS FAILED"
    )
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
