#!/usr/bin/env python3
"""Differential transcript comparison for the isolated comparison lane.

Checks operation results, execution order, final audits, and poststate summaries
from the pinned lifetime transcripts, preserves typed ready-vs-quota policy
differences, verifies IC-1..IC-8 expectations against published source semantics,
and runs deliberate mutation cases that must be rejected. Python/model/static
evidence only; no compiler, VM/native run, QEMU, scope, or host scratch.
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
TRANSCRIPTS_REL = "verification/sessions/bounded-storage/evidence/oracle/lifetime/transcripts.json"
TRANSCRIPTS_PATH = ROOT / TRANSCRIPTS_REL
EXPECTATIONS_REL = "fixtures/transcript-expectations.json"
EXPECTATIONS_PATH = WORK / EXPECTATIONS_REL
REPORT_PATH = EVIDENCE / "transcript-comparison.json"
TEXT_PATH = EVIDENCE / "transcript-comparison.txt"

POLICY_SCHEMA = "bloodos.verification.sessions.bounded-storage.transcript-policy.v1"
EXPECTATIONS_SCHEMA = "bloodos.verification.sessions.bounded-storage.transcript-expectations.v1"
REPORT_SCHEMA = "bloodos.verification.sessions.bounded-storage.transcript-comparison.v1"
GUEST_MAX_REVOCATION_HISTORY = 8
IC_IDS = [f"IC-{i}" for i in range(1, 9)]
IC_PUBLISHED_SEMANTICS = [
    ("IC-1", "snapshot_vs_state_parity", "expected_semantic_divergence_fail_closed"),
    ("IC-2", "revocation_history_identity_and_denial_codes", "expected_semantic_divergence_fail_closed"),
    ("IC-3", "expired_unrevoked_reclamation_policy", "incompatible_policy_do_not_merge"),
    ("IC-4", "revoked_history_capacity_and_eviction", "incompatible_policy_do_not_merge"),
    ("IC-5", "session_compaction_granularity", "expected_semantic_divergence_fail_closed"),
    ("IC-6", "typed_generation_exhaustion_api", "incompatible_public_api_do_not_merge"),
    ("IC-7", "guest_enumeration_gap", "expected_gap_documented"),
    ("IC-8", "host_refactor_equivalence", "expected_semantic_divergence_fail_closed"),
]


class ExpectationBuildError(ValueError):
    pass


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def parse_failure_enum(path: Path) -> set[str]:
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"missing/symlink Failure source {path}")
    text = path.read_text(encoding="utf-8")
    match = re.search(r"pub\s+enum\s+Failure\s*\{(.*?)\n\}", text, re.DOTALL)
    if not match:
        raise ValueError(f"pub enum Failure not found in {path}")
    names: set[str] = set()
    for raw in match.group(1).splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        name_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", line)
        if name_match:
            names.add(name_match.group(1))
    return names


def load_policy(expected: dict) -> dict:
    policy = expected.get("transcript_comparison")
    if not isinstance(policy, dict):
        raise ValueError("expected-outcomes missing transcript_comparison policy")
    if policy.get("schema") != POLICY_SCHEMA:
        raise ValueError(f"transcript_comparison schema mismatch: {policy.get('schema')!r}")
    return policy


def failure_sets_from_policy(policy: dict) -> dict[str, set[str]]:
    sources = policy["failure_enum_sources"]
    variant_map = policy["variant_failure_source"]
    by_key = {}
    for key, rel_path in sources.items():
        if not lib.safe_relative(rel_path):
            raise ValueError(f"unsafe failure enum source {rel_path!r}")
        by_key[key] = parse_failure_enum(ROOT / rel_path)
    out = {}
    for variant, key in variant_map.items():
        out[variant] = set(by_key[key])
    return out


def step_payload(step) -> tuple[dict | None, str | None]:
    """Validate one transcript step and return its canonical payload."""
    if not isinstance(step, dict):
        return None, "malformed_step: step is not an object"
    label = step.get("label")
    if not isinstance(label, str) or not label:
        return None, "malformed_step: missing/non-string label"
    if "observe" in step:
        if step.get("observe") is not True:
            return None, "malformed_step: observe must be true"
        if set(step) == {"label", "observe", "result"}:
            return {"observe": True, "result": step["result"]}, None
        if set(step) == {"label", "observe", "error"} and isinstance(step.get("error"), str):
            return {"observe": True, "error": step["error"]}, None
        return None, "malformed_step: unexpected keys on observation"
    if "ok" not in step or not isinstance(step.get("ok"), bool):
        return None, "malformed_step: missing/non-bool ok"
    if step["ok"]:
        if set(step) != {"label", "ok", "result"}:
            return None, "malformed_step: success step must contain label/ok/result"
        return {"ok": True, "result": step["result"]}, None
    if set(step) != {"label", "ok", "error"} or not isinstance(step.get("error"), str):
        return None, "malformed_step: failure step must contain label/ok/error"
    return {"ok": False, "error": step["error"]}, None


def outcome_descriptor(payload: dict) -> str:
    if payload.get("observe"):
        if "error" in payload:
            return "observe_error:" + str(payload["error"])
        result = payload.get("result")
        if result is None:
            return "none"
        if isinstance(result, dict) and "revoked" in result:
            return (
                f"capability(id={result.get('id')},holder={result.get('holder')},"
                f"revoked={str(result.get('revoked')).lower()},"
                f"expires_at={result.get('expires_at')})"
            )
        if isinstance(result, dict) and "state" in result:
            return f"session(id={result.get('id')},state={result.get('state')})"
        return "observe:" + canonical(result)
    if payload.get("ok"):
        result = payload.get("result")
        if isinstance(result, dict) and set(result) == {"number", "generation"}:
            return f"display({result['number']},{result['generation']})"
        return "ok:" + canonical(result)
    return "error:" + str(payload.get("error"))


def build_expectations(transcripts: dict, policy: dict, source_sha256: str) -> dict:
    if not isinstance(transcripts, dict) or not isinstance(transcripts.get("scenarios"), dict):
        raise ExpectationBuildError("transcripts missing scenarios object")
    scenarios_in = transcripts["scenarios"]
    required_scenarios = list(policy["required_scenarios"])
    variants = list(policy["required_variants"])
    host_variants = list(policy["host_variants"])
    guest_variants = list(policy["guest_variants"])
    columns = list(policy["summary_columns"])
    if len(guest_variants) != 2:
        raise ExpectationBuildError("exactly two guest variants are required")
    if set(host_variants) | set(guest_variants) != set(variants):
        raise ExpectationBuildError("host/guest variant split does not cover required variants")
    if set(host_variants) & set(guest_variants):
        raise ExpectationBuildError("host/guest variants overlap")
    if set(scenarios_in) != set(required_scenarios):
        raise ExpectationBuildError(
            f"scenario set mismatch: {sorted(scenarios_in)} != {sorted(required_scenarios)}"
        )
    scenarios_out: dict[str, dict] = {}
    for scenario in required_scenarios:
        runs = transcripts["scenarios"][scenario].get("runs")
        if not isinstance(runs, dict):
            raise ExpectationBuildError(f"{scenario}: runs object missing")
        if set(runs) != set(variants):
            raise ExpectationBuildError(
                f"{scenario}: variant set mismatch {sorted(runs)} != {sorted(variants)}"
            )
        labels: list[str] | None = None
        config = None
        outcomes: dict[str, list] = {}
        poststate: dict[str, list] = {}
        final_audits: dict[str, list] = {}
        for variant in variants:
            run = runs[variant]
            if not isinstance(run, dict):
                raise ExpectationBuildError(f"{scenario}/{variant}: run is not an object")
            cfg = run.get("config")
            if not isinstance(cfg, dict):
                raise ExpectationBuildError(f"{scenario}/{variant}: config object missing")
            if config is None:
                config = cfg
            elif canonical(cfg) != canonical(config):
                raise ExpectationBuildError(f"{scenario}/{variant}: config differs across variants")
            steps = run.get("steps")
            if not isinstance(steps, list):
                raise ExpectationBuildError(f"{scenario}/{variant}: steps list missing")
            run_labels = []
            payloads = []
            for step in steps:
                payload, error = step_payload(step)
                if error:
                    raise ExpectationBuildError(f"{scenario}/{variant}: {error}")
                run_labels.append(step["label"])
                payloads.append(payload)
            if labels is None:
                labels = run_labels
            elif run_labels != labels:
                raise ExpectationBuildError(f"{scenario}/{variant}: step labels differ")
            outcomes[variant] = payloads
            summary = run.get("summary")
            if not isinstance(summary, dict) or set(summary) != set(columns):
                raise ExpectationBuildError(
                    f"{scenario}/{variant}: summary keys differ from summary_columns"
                )
            poststate[variant] = [summary[column] for column in columns]
            audit = run.get("final_audit")
            if not isinstance(audit, list):
                raise ExpectationBuildError(f"{scenario}/{variant}: final_audit missing")
            final_audits[variant] = audit
        assert labels is not None and config is not None
        ready_guest, quota_guest = guest_variants
        diff_map = policy.get("difference_classes", {}).get(scenario, {})
        if not isinstance(diff_map, dict):
            raise ExpectationBuildError(f"{scenario}: difference_classes entry must be an object")
        diffs = []
        observed_labels = set()
        for index, label in enumerate(labels):
            left = outcomes[ready_guest][index]
            right = outcomes[quota_guest][index]
            if canonical(left) == canonical(right):
                continue
            observed_labels.add(label)
            if label not in diff_map:
                raise ExpectationBuildError(
                    f"{scenario}/{label}: unclassified ready-vs-quota difference"
                )
            ic = diff_map[label]
            if ic not in IC_IDS:
                raise ExpectationBuildError(f"{scenario}/{label}: unknown IC {ic!r}")
            diffs.append(
                {
                    "label": label,
                    "ic": ic,
                    "ready": outcome_descriptor(left),
                    "quota": outcome_descriptor(right),
                }
            )
        extra_policy = sorted(set(diff_map) - observed_labels)
        if extra_policy:
            raise ExpectationBuildError(
                f"{scenario}: difference_classes lists non-differing labels {extra_policy}"
            )
        scenarios_out[scenario] = {
            "config": config,
            "labels": labels,
            "outcomes": outcomes,
            "poststate": poststate,
            "final_audits": final_audits,
            "guest_differences": diffs,
        }
    return {
        "schema": EXPECTATIONS_SCHEMA,
        "scope": (
            "generated deterministic golden snapshot of pinned lifetime transcript "
            "operation outcomes, poststate summaries, and classified typed guest policy "
            "differences; Python/model evidence only, not Blood compiler/runtime evidence"
        ),
        "source": TRANSCRIPTS_REL,
        "source_sha256": source_sha256,
        "summary_columns": columns,
        "host_variants": host_variants,
        "guest_variants": guest_variants,
        "required_scenarios": required_scenarios,
        "required_variants": variants,
        "scenarios": scenarios_out,
    }


def compare_documents(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    failure_sets: dict[str, set[str]],
) -> list[str]:
    failures: list[str] = []
    if not isinstance(expectations, dict) or expectations.get("schema") != EXPECTATIONS_SCHEMA:
        return [f"schema_mismatch: expectations schema {expectations.get('schema') if isinstance(expectations, dict) else None!r}"]
    if expectations.get("summary_columns") != policy.get("summary_columns"):
        failures.append("stale_expectations_policy: summary_columns differ")
    if expectations.get("host_variants") != policy.get("host_variants"):
        failures.append("stale_expectations_policy: host_variants differ")
    if expectations.get("guest_variants") != policy.get("guest_variants"):
        failures.append("stale_expectations_policy: guest_variants differ")
    if expectations.get("required_scenarios") != policy.get("required_scenarios"):
        failures.append("stale_expectations_policy: required_scenarios differ")
    if expectations.get("required_variants") != policy.get("required_variants"):
        failures.append("stale_expectations_policy: required_variants differ")

    required_scenarios = list(policy["required_scenarios"])
    required_variants = list(policy["required_variants"])
    host_variants = list(policy["host_variants"])
    guest_variants = list(policy["guest_variants"])
    columns = list(policy["summary_columns"])

    if not isinstance(transcripts, dict) or not isinstance(transcripts.get("scenarios"), dict):
        return failures + ["malformed_transcript: missing scenarios object"]
    scenarios_in = transcripts["scenarios"]
    for scenario in required_scenarios:
        if scenario not in scenarios_in:
            failures.append(f"missing_scenario:{scenario}")
    for scenario in sorted(set(scenarios_in) - set(required_scenarios)):
        failures.append(f"unexpected_scenario:{scenario}")

    known_ics = {item[0] for item in IC_PUBLISHED_SEMANTICS}
    exp_scenarios = expectations.get("scenarios", {})

    for scenario in required_scenarios:
        if scenario not in scenarios_in:
            continue
        exp_scenario = exp_scenarios.get(scenario)
        if not isinstance(exp_scenario, dict):
            failures.append(f"expectations_mismatch:{scenario}: golden scenario missing")
            continue
        data = scenarios_in[scenario]
        runs = data.get("runs") if isinstance(data, dict) else None
        if not isinstance(runs, dict):
            failures.append(f"malformed_transcript:{scenario}: runs missing")
            continue
        for variant in required_variants:
            if variant not in runs:
                failures.append(f"missing_variant:{scenario}/{variant}")
        for variant in sorted(set(runs) - set(required_variants)):
            failures.append(f"unexpected_variant:{scenario}/{variant}")

        exp_config = exp_scenario.get("config")
        exp_labels = exp_scenario.get("labels")
        if not isinstance(exp_labels, list):
            failures.append(f"expectations_mismatch:{scenario}: labels missing")
            continue

        payloads: dict[str, list[dict]] = {}
        run_summaries: dict[str, dict] = {}
        run_audits: dict[str, list] = {}
        run_configs: dict[str, dict] = {}
        for variant in required_variants:
            run = runs.get(variant)
            if not isinstance(run, dict):
                continue
            cfg = run.get("config")
            run_configs[variant] = cfg
            if canonical(cfg) != canonical(exp_config):
                failures.append(f"config_mismatch:{scenario}/{variant}")
            steps = run.get("steps")
            if not isinstance(steps, list):
                failures.append(f"malformed_transcript:{scenario}/{variant}: steps missing")
                continue
            actual_labels = []
            actual_payloads: list[dict] = []
            malformed = False
            for step in steps:
                payload, error = step_payload(step)
                if error:
                    failures.append(f"malformed_step:{scenario}/{variant}:{error}")
                    malformed = True
                    break
                label = step.get("label")
                actual_labels.append(label)
                actual_payloads.append(payload)
                error_code = None
                if payload.get("observe") and "error" in payload:
                    error_code = payload.get("error")
                elif not payload.get("observe") and payload.get("ok") is False:
                    error_code = payload.get("error")
                if error_code is not None and error_code not in failure_sets.get(variant, set()):
                    failures.append(
                        f"untyped_failure:{scenario}/{variant}/{label}:{error_code}"
                    )
            if malformed:
                continue
            if actual_labels != exp_labels:
                failures.append(
                    f"step_sequence_mismatch:{scenario}/{variant}: expected {len(exp_labels)} labels, observed {len(actual_labels)}"
                )
                continue
            payloads[variant] = actual_payloads
            exp_payloads = exp_scenario.get("outcomes", {}).get(variant)
            if not isinstance(exp_payloads, list) or len(exp_payloads) != len(actual_payloads):
                failures.append(f"expectations_mismatch:{scenario}/{variant}: outcomes shape")
            else:
                for label, actual, expected in zip(actual_labels, actual_payloads, exp_payloads):
                    if canonical(actual) != canonical(expected):
                        failures.append(f"golden_outcome_mismatch:{scenario}/{variant}/{label}")
                        if expected.get("ok") is False and actual.get("ok") is True:
                            failures.append(f"unexpected_success:{scenario}/{variant}/{label}")
                        if expected.get("ok") is True and actual.get("ok") is False:
                            failures.append(f"unexpected_denial:{scenario}/{variant}/{label}")
            summary = run.get("summary")
            if not isinstance(summary, dict) or set(summary) != set(columns):
                failures.append(f"malformed_poststate:{scenario}/{variant}")
            else:
                run_summaries[variant] = summary
                actual_post = [summary[column] for column in columns]
                expected_post = exp_scenario.get("poststate", {}).get(variant)
                if actual_post != expected_post:
                    for column, actual_value, expected_value in zip(
                        columns, actual_post, expected_post or []
                    ):
                        if actual_value != expected_value:
                            failures.append(
                                f"poststate_mismatch:{scenario}/{variant}/{column}:{actual_value}!={expected_value}"
                            )
                    if expected_post is None or len(expected_post) != len(actual_post):
                        failures.append(f"poststate_mismatch:{scenario}/{variant}:shape")
                for column in columns:
                    value = summary.get(column)
                    if value is not None and (
                        isinstance(value, bool) or not isinstance(value, int) or value < 0
                    ):
                        failures.append(
                            f"malformed_poststate:{scenario}/{variant}/{column}:{value!r}"
                        )
                if summary.get("tombstones") is not None:
                    tombstones = summary.get("tombstones")
                    if variant == "quota_guest":
                        if not isinstance(tombstones, int) or not (0 <= tombstones <= GUEST_MAX_REVOCATION_HISTORY):
                            failures.append(
                                f"policy_poststate_violation:{scenario}/{variant}/tombstones:{tombstones}"
                            )
                    elif tombstones != 0:
                        failures.append(
                            f"policy_poststate_violation:{scenario}/{variant}/tombstones:{tombstones}"
                        )
            audit = run.get("final_audit")
            if not isinstance(audit, list):
                failures.append(f"malformed_audit:{scenario}/{variant}")
            else:
                run_audits[variant] = audit
                if audit != []:
                    failures.append(f"audit_not_clean:{scenario}/{variant}")
                exp_audit = exp_scenario.get("final_audits", {}).get(variant)
                if exp_audit is not None and canonical(audit) != canonical(exp_audit):
                    failures.append(f"golden_audit_mismatch:{scenario}/{variant}")

        # Host equivalence across config, operation results, poststate, and audit.
        available_hosts = [v for v in host_variants if v in payloads]
        if len(available_hosts) == len(host_variants) and available_hosts:
            base = available_hosts[0]
            for other in available_hosts[1:]:
                if canonical(payloads[other]) != canonical(payloads[base]):
                    failures.append(f"host_parity_mismatch:{scenario}/{other}:outcomes")
                if canonical(run_configs.get(other)) != canonical(run_configs.get(base)):
                    failures.append(f"host_parity_mismatch:{scenario}/{other}:config")
                if canonical(run_summaries.get(other)) != canonical(run_summaries.get(base)):
                    failures.append(f"host_parity_mismatch:{scenario}/{other}:poststate")
                if canonical(run_audits.get(other)) != canonical(run_audits.get(base)):
                    failures.append(f"host_parity_mismatch:{scenario}/{other}:audit")

        # Typed policy differences between the two guest variants.
        ready_guest, quota_guest = guest_variants
        if ready_guest in payloads and quota_guest in payloads:
            actual_diffs: dict[str, tuple[str, str]] = {}
            for index, label in enumerate(exp_labels):
                left = payloads[ready_guest][index]
                right = payloads[quota_guest][index]
                if canonical(left) != canonical(right):
                    actual_diffs[label] = (
                        outcome_descriptor(left),
                        outcome_descriptor(right),
                    )
            expected_diffs = exp_scenario.get("guest_differences", [])
            expected_by_label = {
                item["label"]: item for item in expected_diffs if isinstance(item, dict) and "label" in item
            }
            for label, item in expected_by_label.items():
                ic = item.get("ic")
                if ic not in known_ics:
                    failures.append(f"unclassified_difference:{scenario}/{label}:{ic}")
                policy_ic = policy.get("difference_classes", {}).get(scenario, {}).get(label)
                if policy_ic != ic:
                    failures.append(
                        f"unclassified_difference:{scenario}/{label}:policy={policy_ic}!={ic}"
                    )
                if label not in actual_diffs:
                    failures.append(f"missing_typed_difference:{scenario}/{label}")
                    continue
                actual_pair = actual_diffs[label]
                if actual_pair != (item.get("ready"), item.get("quota")):
                    failures.append(
                        f"typed_difference_mismatch:{scenario}/{label}:"
                        f"{actual_pair[0]}|{actual_pair[1]} != {item.get('ready')}|{item.get('quota')}"
                    )
            for label in sorted(set(actual_diffs) - set(expected_by_label)):
                failures.append(f"unexpected_typed_difference:{scenario}/{label}")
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


def semantic_checks(policy: dict, expected_outcomes: dict) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []
    sources = {}
    for key, rel_path in policy.get("failure_enum_sources", {}).items():
        sources[key] = (ROOT / rel_path).read_text(encoding="utf-8")
    published = sources.get("published", "")
    ready = sources.get("ready", "")
    quota = sources.get("quota", "")
    ready_policy = (
        WORK / "inputs" / "deltas" / "ready" / "session_policy.blood"
    ).read_text(encoding="utf-8")
    quota_policy = (
        WORK / "inputs" / "deltas" / "quota_release" / "session_policy.blood"
    ).read_text(encoding="utf-8")
    ready_guest = WORK / "inputs" / "deltas" / "ready" / "session_storage.blood"
    quota_guest = WORK / "inputs" / "deltas" / "quota_release" / "session_storage.blood"
    ready_guest_text = ready_guest.read_text(encoding="utf-8")
    quota_guest_text = quota_guest.read_text(encoding="utf-8")
    try:
        failure_sets = failure_sets_from_policy(policy)
    except Exception as exc:  # noqa: BLE001
        return [("failure_enum_parse", False, str(exc))]
    published_failures = failure_sets.get("published_host", set())
    ready_failures = failure_sets.get("ready_host", set())
    quota_failures = failure_sets.get("quota_host", set())

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    check(
        "published_failure_enum_semantics",
        {"Revoked", "AlreadyRevoked", "CapabilityNotFound", "AccessDenied", "Expired", "CapabilityLimit"}.issubset(published_failures)
        and "GenerationExhausted" not in published_failures,
        "published has baseline typed failures and lacks GenerationExhausted (IC-6)",
    )
    check(
        "quota_adds_generation_exhausted_only",
        "GenerationExhausted" in quota_failures and "GenerationExhausted" not in ready_failures,
        "quota adds Failure.GenerationExhausted; published/ready lack it (IC-6)",
    )
    check(
        "published_unbounded_vec_semantics",
        "p_reclaim" not in published and "SessionState.Closed" in published,
        "published host retains Vec records, no storage reclamation hooks (IC-4)",
    )
    check(
        "published_has_capabilities_of_and_no_guest",
        "pub fn Realm.capabilities_of" in published and "GuestRealm" not in published,
        "published enumerates host capabilities_of; no guest realm (IC-7)",
    )
    check(
        "ready_host_lacks_generation_api",
        "initial_display_generation" not in ready and "GenerationExhausted" not in ready,
        "ready lacks quota generation API (IC-6)",
    )
    check(
        "ready_guest_reclaims_closed_and_dead_leaf",
        "GUEST_MAX_SESSIONS: u64 = 8u64;" in ready_guest_text
        and "GUEST_MAX_CAPABILITIES: u64 = 16u64;" in ready_guest_text
        and "GUEST_MAX_REVOCATION_HISTORY" not in ready_guest_text
        and "c.revoked || now >= c.expires_at" in ready_guest_text
        and "SessionState.Closed" in ready_guest_text,
        "ready guest bounded 8/16, reclaims one Closed and revoked-or-expired unreferenced leaf (IC-1/3/4/5)",
    )
    check(
        "ready_host_retention_noop",
        "fn p_reclaim_session" in ready and "fn p_reclaim_capability" in ready
        and "retained = r.sessions.len()" in ready
        and "retained = r.caps.len()" in ready,
        "ready host retention hooks no-op (IC-8 host parity)",
    )
    check(
        "quota_guest_reclaims_revoked_only_into_tombstones",
        "GUEST_MAX_CAPABILITIES: u64 = 16u64;" in quota_guest_text
        and "GUEST_MAX_REVOCATION_HISTORY: u64 = 8u64;" in quota_guest_text
        and "if c.revoked && g.revocation_history_count < GUEST_MAX_REVOCATION_HISTORY" in quota_guest_text
        and "c.revoked || now >= c.expires_at" not in quota_guest_text,
        "quota guest tombstones revoked newest-first, never expired-unrevoked, 8-history bound (IC-2/3/4)",
    )
    check(
        "quota_guest_compacts_all_closed",
        "fn p_reclaim_sessions" in quota_guest_text
        and "!(s.state is SessionState.Closed)" in quota_guest_text,
        "quota compacts all Closed records at capacity (IC-5)",
    )
    check(
        "quota_generation_checks_pre_mutation",
        "initial_display_generation" in quota
        and "if s.p_next_session() == std.u64.MAX" in quota_policy
        and "if s.p_next_cap() == std.u64.MAX" in quota_policy
        and "if s.p_display_at(di).generation == std.u64.MAX" in quota_policy
        and "fn next_generation(current: u64)" in quota_policy,
        "quota checks display generation and next_session/next_cap at u64 MAX before mutation (IC-6)",
    )
    check(
        "unchecked_increment_remains_published_ready",
        "rec.generation + 1u64" in published
        and "rec.generation + 1u64" in ready_policy
        and "GenerationExhausted" not in ready_policy,
        "published/ready keep unchecked increments; overflow behavior UNKNOWN (IC-6/8)",
    )
    check(
        "guest_enumeration_gap_matches_sources",
        "GuestRealm.capabilities_of" not in ready_guest_text
        and "GuestRealm.capabilities_of" not in quota_guest_text
        and "pub fn Realm.capabilities_of" in ready
        and "pub fn Realm.capabilities_of" in quota,
        "host Realm has capabilities_of; GuestRealm lacks it (IC-7)",
    )

    outcomes = expected_outcomes.get("incompatibility_classes", [])
    expected_table = [
        {
            "id": item_id,
            "class": class_name,
            "classification": classification,
        }
        for item_id, class_name, classification in IC_PUBLISHED_SEMANTICS
    ]
    observed_table = [
        {
            "id": item.get("id"),
            "class": item.get("class"),
            "classification": item.get("classification"),
        }
        for item in outcomes
        if isinstance(item, dict)
    ]
    check(
        "ic1_ic8_semantics_and_classifications",
        observed_table == expected_table,
        "IC-1..IC-8 ids/classes/classifications match published-semantics review",
    )
    outcome_classes = expected_outcomes.get("outcome_classes", {})
    check(
        "ic_classifications_defined",
        all(item["classification"] in outcome_classes for item in expected_table),
        "all IC classifications defined in outcome_classes",
    )
    policy_pairs = sorted(
        {
            (scenario, label, ic)
            for scenario, mapping in policy.get("difference_classes", {}).items()
            if isinstance(mapping, dict)
            for label, ic in mapping.items()
        }
    )
    known_ids = {item_id for item_id, _, _ in IC_PUBLISHED_SEMANTICS}
    check(
        "typed_difference_policy_uses_known_ics",
        all(ic in known_ids for _, _, ic in policy_pairs) and bool(policy_pairs),
        f"{len(policy_pairs)} classified ready-vs-quota differences",
    )
    return checks


def _step_by_label(doc: dict, scenario: str, variant: str, label: str) -> dict:
    for step in doc["scenarios"][scenario]["runs"][variant]["steps"]:
        if step.get("label") == label:
            return step
    raise KeyError(f"mutation target missing: {scenario}/{variant}/{label}")


def _replace_step_payload(step: dict, payload: dict) -> None:
    label = step["label"]
    step.clear()
    step["label"] = label
    if "observe" in payload:
        step["observe"] = True
        step["result"] = copy.deepcopy(payload["result"])
    elif payload.get("ok"):
        step["ok"] = True
        step["result"] = copy.deepcopy(payload["result"])
    else:
        step["ok"] = False
        step["error"] = payload["error"]


def mutation_cases(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    failure_sets: dict[str, set[str]],
) -> list[dict]:
    def run_case(name: str, expected_codes: list[str], mutate) -> dict:
        mutated = copy.deepcopy(transcripts)
        mutate(mutated)
        failures = compare_documents(mutated, expectations, policy, failure_sets)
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

    def m_host_step(doc):
        step = _step_by_label(doc, "long_lived_grants", "published_host", "use_long_live")
        step["result"] = {"number": 99, "generation": 2}

    def m_host_poststate(doc):
        doc["scenarios"]["close_retry"]["runs"]["published_host"]["summary"]["next_cap"] += 1

    def m_audit(doc):
        doc["scenarios"]["long_lived_grants"]["runs"]["quota_guest"]["final_audit"] = [
            {"violation": "CapabilityStaleDisplay"}
        ]

    def m_collapse_policy(doc):
        step = _step_by_label(doc, "epoch_expiry", "quota_guest", "pressure_grant")
        step.clear()
        step.update({"label": "pressure_grant", "ok": True, "result": 17})

    def m_typed_difference_changed(doc):
        step = _step_by_label(doc, "long_lived_grants", "ready_guest", "use_b_cap2")
        step["error"] = "WrongHolder"

    def m_unexpected_difference(doc):
        step = _step_by_label(doc, "epoch_expiry", "ready_guest", "use_cap1_at_epoch")
        step["error"] = "AccessDenied"

    def m_unsafe_success(doc):
        step = _step_by_label(doc, "tombstone_eviction", "quota_guest", "use_a_cap9_final")
        step.clear()
        step.update(
            {
                "label": "use_a_cap9_final",
                "ok": True,
                "result": {"number": 99, "generation": 1},
            }
        )

    def m_untyped_failure(doc):
        step = _step_by_label(doc, "long_lived_grants", "ready_guest", "use_b_cap2")
        step["error"] = "NotATypedFailure"

    def m_quota_generation_missing_in_ready(doc):
        step = _step_by_label(doc, "epoch_expiry", "ready_guest", "use_cap1_at_epoch")
        step["error"] = "GenerationExhausted"

    def m_guest_poststate(doc):
        doc["scenarios"]["tombstone_eviction"]["runs"]["quota_guest"]["summary"]["tombstones"] = 7

    def m_ready_tombstone(doc):
        doc["scenarios"]["long_lived_grants"]["runs"]["ready_guest"]["summary"]["tombstones"] = 1

    def m_step_dropped(doc):
        doc["scenarios"]["close_retry"]["runs"]["ready_guest"]["steps"].pop()

    def m_step_reordered(doc):
        steps = doc["scenarios"]["slot_reuse"]["runs"]["quota_guest"]["steps"]
        steps[0], steps[1] = steps[1], steps[0]

    def m_missing_variant(doc):
        del doc["scenarios"]["close_retry"]["runs"]["ready_host"]

    def m_missing_scenario(doc):
        del doc["scenarios"]["tombstone_eviction"]

    def m_unexpected_scenario(doc):
        doc["scenarios"]["extra_scenario"] = copy.deepcopy(doc["scenarios"]["close_retry"])

    def m_config(doc):
        doc["scenarios"]["slot_reuse"]["runs"]["quota_host"]["config"]["max_sessions"] = 99

    def m_malformed_step(doc):
        step = _step_by_label(doc, "long_lived_grants", "published_host", "use_long_live")
        step.clear()
        step.update({"label": "use_long_live", "ok": "yes", "result": {}})

    def m_host_result_to_guest(doc):
        step = _step_by_label(doc, "tombstone_eviction", "quota_host", "check_a_final")
        step.clear()
        step.update({"label": "check_a_final", "ok": False, "error": "AccessDenied"})

    def m_expectations_tampered(doc):
        doc["scenarios"]["long_lived_grants"]["outcomes"]["published_host"][0]["result"] = 999

    cases = [
        ("host_step_result_changed", ["host_parity_mismatch", "golden_outcome_mismatch"], m_host_step),
        ("host_poststate_changed", ["host_parity_mismatch", "poststate_mismatch"], m_host_poststate),
        ("audit_not_clean", ["audit_not_clean"], m_audit),
        ("collapsed_policy_difference", ["missing_typed_difference"], m_collapse_policy),
        ("typed_difference_changed", ["typed_difference_mismatch"], m_typed_difference_changed),
        ("unexpected_guest_difference", ["unexpected_typed_difference"], m_unexpected_difference),
        ("unsafe_access_success", ["unexpected_success"], m_unsafe_success),
        ("untyped_failure", ["untyped_failure"], m_untyped_failure),
        ("wrong_variant_failure_type", ["untyped_failure"], m_quota_generation_missing_in_ready),
        ("guest_poststate_changed", ["poststate_mismatch"], m_guest_poststate),
        ("ready_guest_tombstone_violation", ["policy_poststate_violation"], m_ready_tombstone),
        ("step_dropped", ["step_sequence_mismatch"], m_step_dropped),
        ("step_reordered", ["step_sequence_mismatch"], m_step_reordered),
        ("missing_variant", ["missing_variant"], m_missing_variant),
        ("missing_scenario", ["missing_scenario"], m_missing_scenario),
        ("unexpected_scenario", ["unexpected_scenario"], m_unexpected_scenario),
        ("config_changed", ["config_mismatch"], m_config),
        ("malformed_step", ["malformed_step"], m_malformed_step),
        ("quota_host_broken_parity", ["host_parity_mismatch"], m_host_result_to_guest),
    ]
    results = [run_case(name, codes, mutate) for name, codes, mutate in cases]

    # Negative fixture-freshness checks: tampered or stale expectations are refused.
    tampered = copy.deepcopy(expectations)
    m_expectations_tampered(tampered)
    tamper_failures = check_expectations_fresh(
        transcripts, tampered, policy, expectations.get("source_sha256", "")
    )
    results.append(
        {
            "name": "expectations_tampered",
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
            "name": "expectations_stale_hash",
            "expected_codes": ["expectations_mismatch"],
            "rejected": any(item.startswith("expectations_mismatch") for item in stale_failures),
            "failures": stale_failures[:8],
        }
    )
    return results


def build_report(
    transcripts: dict,
    expectations: dict,
    policy: dict,
    expected_outcomes: dict,
    source_sha256: str,
) -> dict:
    failure_sets = failure_sets_from_policy(policy)
    freshness_failures = check_expectations_fresh(
        transcripts, expectations, policy, source_sha256
    )
    source_binding_failures = []
    if expectations.get("source_sha256") != source_sha256:
        source_binding_failures.append("stale_expectations: source_sha256 differs from transcripts")
    comparison_failures = compare_documents(
        transcripts, expectations, policy, failure_sets
    )
    semantic = semantic_checks(policy, expected_outcomes)
    mutations = mutation_cases(transcripts, expectations, policy, failure_sets)
    scenario_summary = {}
    for scenario in policy["required_scenarios"]:
        data = transcripts.get("scenarios", {}).get(scenario, {})
        diffs = expectations.get("scenarios", {}).get(scenario, {}).get(
            "guest_differences", []
        )
        scenario_summary[scenario] = {
            "labels": len(expectations.get("scenarios", {}).get(scenario, {}).get("labels", [])),
            "typed_guest_differences": len(diffs),
            "ics": sorted({item.get("ic") for item in diffs}),
        }
    failures = source_binding_failures + freshness_failures + comparison_failures
    checks = []
    for name, ok, detail in semantic:
        checks.append({"name": name, "ok": ok, "detail": detail})
    checks.append(
        {
            "name": "expectations_fresh_deterministic",
            "ok": not freshness_failures,
            "detail": "; ".join(freshness_failures),
        }
    )
    checks.append(
        {
            "name": "transcripts_exact_results_order_audits_poststate",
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
        if not failures and not source_binding_failures and all(item["ok"] for item in checks)
        else "FAIL"
    )
    return {
        "schema": REPORT_SCHEMA,
        "scope": (
            "deterministic Python transcript/poststate comparison and mutation tests "
            "over pinned model transcripts plus static source semantics; not Blood "
            "compiler/VM/native/QEMU/boot evidence"
        ),
        "source": TRANSCRIPTS_REL,
        "source_sha256": source_sha256,
        "expectations_sha256": lib.sha256_file(EXPECTATIONS_PATH),
        "status": status,
        "scenario_summary": scenario_summary,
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
            print(f"compare_transcripts: refusing symlink {label}", file=sys.stderr)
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
        print(f"compare_transcripts: FATAL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    lib.write_json(out_path, report)
    lines = [
        "verification/sessions/bounded-storage differential transcript comparison",
        f"source={TRANSCRIPTS_REL} sha256={source_sha}",
        f"expectations={EXPECTATIONS_REL} sha256={report['expectations_sha256']}",
        "scope: Python model transcripts + static source semantics only; not Blood execution",
        "",
    ]
    for check in report["checks"]:
        lines.append(
            f"{'PASS' if check['ok'] else 'FAIL'} {check['name']}"
            + (f": {check['detail']}" if check["detail"] and not check["ok"] else "")
        )
    lines.append("")
    lines.append(f"scenarios={len(report['scenario_summary'])} failures={len(report['failures'])}")
    lines.append("ALL TRANSCRIPT CHECKS PASSED" if report["status"] == "PASS" else "TRANSCRIPT CHECKS FAILED")
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
