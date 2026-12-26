"""Command-line interface for the independent BloodOS evaluation framework."""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION
from .adapters import list_adapters, load_adapter, load_target_specs
from .agent_tasks import prepare_fixture
from .workloads import FAMILIES, family_listing
from .compare import compare_runs, load_run, write_comparison
from .harness import load_harnesses, validate_harness_selection
from .holdout import load_holdout_config, public_key_info, resolve_key, suite_descriptor
from .hostinfo import host_fingerprint
from .matrix import build_plan, validate_plan
from .runner import human_ingest_result, run_campaign
from .sandbox import mount_policy_summary, sandbox_availability
from .qemu_boot import qemu_capability_probe, run_qemu_boot
from .blood_smoke import (
    blood_smoke_capability_probe,
    run_blood_current_source_v2_check,
    run_blood_current_source_v3_check,
    run_blood_smoke_artifact_only,
)
from .util import is_under_approved_temp

EVAL_DIR = Path(__file__).resolve().parents[1]
CONFIG_DIR = EVAL_DIR / "config"
DEFAULT_RESULTS_DIR = EVAL_DIR / "results"


def _parse_csv(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    parts = [p.strip() for p in value.split(",") if p.strip()]
    return parts or None


def _inside_eval(path: Path | str, what: str) -> Path:
    p = Path(path)
    if not p.is_absolute():
        p = (Path.cwd() / p).resolve()
    else:
        p = p.resolve()
    if not (p == EVAL_DIR or EVAL_DIR in p.parents or is_under_approved_temp(p)):
        raise SystemExit(f"{what} must stay inside {EVAL_DIR} or repo-local .bloodos work/tmp/cache scratch: {p}")
    return p


def _resolve_target_ids(args_target: str) -> List[str]:
    specs = load_target_specs(CONFIG_DIR)
    names = _parse_csv(args_target) or ["host-local"]
    if names == ["all"]:
        return list(specs.keys())
    unknown = [n for n in names if n not in specs]
    if unknown:
        raise SystemExit(f"unknown target ids: {unknown}; known: {sorted(specs)}")
    return names


def cmd_probe(args: argparse.Namespace) -> int:
    profile_txt = None
    holdout = load_holdout_config(CONFIG_DIR)
    harnesses = load_harnesses(CONFIG_DIR, args.harness_config)
    adapters = list_adapters(CONFIG_DIR, sandbox_requested=args.sandbox)
    info: Dict[str, Any] = {
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "evaluation_dir": str(EVAL_DIR),
        "config_dir": str(CONFIG_DIR),
        "host": host_fingerprint(EVAL_DIR.parent),
        "sandbox": sandbox_availability(),
        "sandbox_mount_policy": mount_policy_summary(),
        "qemu_boot": qemu_capability_probe(),
        "blood_payload_smoke": blood_smoke_capability_probe(EVAL_DIR.parent),
        "targets": [
            {
                "id": a.target_id,
                "kind": a.kind,
                "label": a.label,
                "available": a.is_available(),
                "unavailable_reason": a.unavailable_reason(),
                "evidence_scope": a.evidence_scope,
                "sandbox_mode": a.sandbox_mode,
                "capabilities": a.capabilities(),
                "requires_for_activation": a.spec.get("requires_for_activation", []),
            }
            for a in adapters
        ],
        "harnesses": {
            hid: {
                "kind": spec.get("kind"),
                "enabled": spec.get("enabled"),
                "model": spec.get("model"),
                "evidence_scope": spec.get("evidence_scope"),
                "label": spec.get("label"),
            }
            for hid, spec in harnesses.items()
        },
        "profiles": json.loads((CONFIG_DIR / "profiles.json").read_text(encoding="utf-8"))["profiles"],
        "holdout": {
            "algorithm": holdout.get("algorithm"),
            "split_fraction": holdout.get("split_fraction"),
            "default_key_is_unsealed": holdout.get("default_key") == "local-dev-unsealed-do-not-treat-as-sealed",
        },
        "workloads": {
            "family_count": len(FAMILIES),
            "dimensions": sorted({d for f in FAMILIES.values() for d in f.dimensions} | {"human_completion", "multi_model_harness"}),
            "suite_sha256": suite_descriptor(FAMILIES)["suite_sha256"],
        },
        "labels": {
            "host_local_scope": "host-process-baseline (not a booted OS image)",
            "os_targets_available": [a.target_id for a in adapters if a.is_available() and a.kind != "local"],
        },
    }
    if args.json:
        print(json.dumps(info, indent=2, sort_keys=True))
    else:
        print(f"{FRAMEWORK_NAME} {FRAMEWORK_VERSION}")
        print(f"evaluation dir: {EVAL_DIR}")
        print(f"sandbox bwrap usable: {info['sandbox'].get('usable')} ({info['sandbox'].get('reason') or 'ok'})")
        print(f"host: {info['host']['distro'].get('pretty_name')} kernel {info['host']['kernel'].get('release')} hardware_profile_id={info['host']['hardware_profile_id']}")
        print("targets:")
        for t in info["targets"]:
            state = "available" if t["available"] else "deferred"
            print(f"  - {t['id']}: {state}; scope={t['evidence_scope']}")
        print(f"workload families: {info['workloads']['family_count']} suite_sha256={info['workloads']['suite_sha256']}")
        print(f"harnesses: {', '.join(sorted(info['harnesses']))}")
        print(f"holdout default unsealed: {info['holdout']['default_key_is_unsealed']}")
    return 0


def cmd_workloads(args: argparse.Namespace) -> int:
    listing = {
        "families": family_listing(),
        "suite": suite_descriptor(FAMILIES),
    }
    print(json.dumps(listing, indent=2, sort_keys=True))
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    out = _inside_eval(args.out, "plan output")
    if out.exists() and not args.force:
        raise SystemExit(f"plan output already exists (pass --force to overwrite): {out}")
    key_info = resolve_key(config_dir=CONFIG_DIR, key_file=args.holdout_key_file)
    target_ids = _resolve_target_ids(args.target)
    plan = build_plan(
        config_dir=CONFIG_DIR,
        target_ids=target_ids,
        split=args.split,
        seed=args.seed,
        profile_name=args.profile,
        families=_parse_csv(args.families),
        max_per_family=args.max_per_family,
        repeats=args.repeats,
        harness_ids=_parse_csv(args.harness) or ["mock-scripted"],
        holdout_key_info=key_info,
        sandbox_requested=args.sandbox,
        harness_override_path=args.harness_config,
    )
    validate_plan(plan, config_dir=CONFIG_DIR)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "plan_path": str(out),
        "plan_core_sha256": plan["plan_core_sha256"],
        "instance_set_sha256": plan["instance_set_sha256"],
        "suite_sha256": plan["suite"]["suite_sha256"],
        "instances": len(plan["instances"]),
        "order_entries": len(plan["order"]),
        "targets": plan["targets_order"],
        "harnesses": plan["harnesses"],
        "split": plan["split"],
        "repeats": plan["repeats"],
        "profile": plan["profile"],
        "holdout": plan["holdout"],
        "gaps_declared_at_plan": plan["gaps_declared_at_plan"],
    }, indent=2, sort_keys=True))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    if args.out is None:
        raise SystemExit("--out is required")
    out = _inside_eval(args.out, "run output")
    harnesses = load_harnesses(CONFIG_DIR, args.harness_config)
    if args.plan:
        plan_path = _inside_eval(args.plan, "plan path")
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        if not args.sandbox:
            args.sandbox = "auto"
        validate_plan(plan, config_dir=CONFIG_DIR)
        profile_name = plan["profile"]
    else:
        key_info = resolve_key(config_dir=CONFIG_DIR, key_file=args.holdout_key_file)
        target_ids = _resolve_target_ids(args.target)
        plan = build_plan(
            config_dir=CONFIG_DIR,
            target_ids=target_ids,
            split=args.split,
            seed=args.seed,
            profile_name=args.profile,
            families=_parse_csv(args.families),
            max_per_family=args.max_per_family,
            repeats=args.repeats,
            harness_ids=_parse_csv(args.harness) or ["mock-scripted"],
            holdout_key_info=key_info,
            sandbox_requested=args.sandbox,
            harness_override_path=args.harness_config,
        )
        validate_plan(plan, config_dir=CONFIG_DIR)
        profile_name = plan["profile"]
    # Ensure selected harnesses exist in current config; custom harness config must be passed on run too.
    validate_harness_selection(harnesses, plan.get("harnesses") or [])
    result = run_campaign(
        eval_dir=EVAL_DIR,
        config_dir=CONFIG_DIR,
        plan=plan,
        out_dir=out,
        profile_name=profile_name,
        harnesses=harnesses,
        sandbox_requested=args.sandbox,
        args_metadata={
            "argv": sys.argv,
            "plan_path_supplied": bool(args.plan),
            "split": plan.get("split"),
            "seed": plan.get("campaign_seed"),
            "profile": profile_name,
            "harness": plan.get("harnesses"),
            "targets_requested": plan.get("targets_order"),
            "sandbox_requested": args.sandbox,
            "holdout_key_file_supplied": bool(args.holdout_key_file),
        },
    )
    if args.json:
        print(json.dumps({k: v for k, v in result.items() if k != "summary"}, indent=2, sort_keys=True))
    else:
        s = result["summary"]
        print(f"run complete: {result['run_id']}")
        print(f"output dir: {result['out_dir']}")
        print(f"report: {result['report_path']}")
        print(f"evidence scope: {s['labels']['evidence_scope']} (host_baseline_only={s['labels']['host_baseline_only']}, os_boot_measured={s['labels']['target_os_boot_measured']})")
        c = s["counts"]
        print(f"results: total={c['total']} pass={c['pass']} fail={c['fail']} skipped={c['skipped']} error={c['error']} timeout={c['timeout']}")
        print(f"scored pass rate: {s['scored_pass_rate']}")
        print(f"temporary tooling removal verified: {s['temporary_tooling']['removal_verified']} (leftovers={s['temporary_tooling']['leftovers']})")
    return 0



def cmd_qemu_boot(args: argparse.Namespace) -> int:
    out = _inside_eval(args.out, "qemu boot evidence output")
    if args.fixture and args.image:
        raise SystemExit("choose either --fixture or --image, not both")
    if not args.fixture and not args.image:
        raise SystemExit("qemu-boot requires --fixture or --image with --image-role")
    if args.image and not args.image_role:
        raise SystemExit("--image requires --image-role os-image|fixture-artifact")
    if args.image and args.image_role == "os-image" and not args.guest_ready_marker:
        raise SystemExit("--image-role os-image requires --guest-ready-marker from guest serial output")
    result = run_qemu_boot(
        eval_dir=EVAL_DIR,
        out_dir=out,
        fixture=bool(args.fixture),
        image_path=Path(args.image).resolve() if args.image else None,
        image_role=args.image_role,
        guest_ready_marker=args.guest_ready_marker,
        guest_failure_marker=args.guest_failure_marker,
        fixture_mode=args.mode,
        seed=args.seed,
        nonce=args.nonce,
        timeout_s=args.timeout_s,
        memory_mb=args.memory_mb,
        accel=args.accel,
        drive_if=args.drive_if,
        max_image_mb=args.max_image_mb,
        image_label=args.image_label,
    )
    summary = {
        "out_dir": str(out),
        "status": result["status"],
        "failure_reason": result.get("failure_reason"),
        "readiness_verified": result["readiness_verified"],
        "labels": result["labels"],
        "boot_timing": result["boot_timing"],
        "artifacts": result["artifacts"]["files"],
        "reproducibility": result["reproducibility"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0



def cmd_blood_smoke(args: argparse.Namespace) -> int:
    out = _inside_eval(args.out, "blood smoke evidence output")
    selected_modes = sum(bool(x) for x in (args.artifact_only, args.current_source_check, args.v3_current_source_check))
    if selected_modes > 1:
        raise SystemExit("choose only one of --artifact-only, --current-source-check, --v3-current-source-check")
    # Default is historical legacy-v1 artifact-only QEMU tests; current-source integration
    # is explicit and fail-closed (never silently skipped or mixed with historical artifacts).
    if args.v3_current_source_check:
        result = run_blood_current_source_v3_check(
            eval_dir=EVAL_DIR,
            out_dir=out,
            toolchain_root=Path(args.toolchain_root).resolve() if args.toolchain_root else None,
            build_timeout_s=args.build_timeout_s,
            timeout_s=args.timeout_s,
            memory_mb=args.memory_mb,
            accel=args.accel,
        )
        summary = {
            "out_dir": str(out),
            "mode": "current_source_v3_check",
            "status": result["status"],
            "failure_closed": result.get("failure_closed"),
            "skipped": result.get("skipped"),
            "failure_reason": result.get("failure_reason"),
            "labels": result["labels"],
            "heavy_gate": result.get("heavy_gate"),
            "dependencies": result["dependencies"],
            "commands_executed": [
                {k: c.get(k) for k in ["label", "returncode", "timed_out", "wall_s", "log_artifact"]}
                for c in result.get("commands_executed", [])
            ],
            "boot_test_parsed": result.get("boot_test_parsed"),
            "independent_sandboxed_qemu_outcomes": [
                {k: c.get(k) for k in ["case_id", "status", "expected_exit", "observed_exit", "timed_out", "control_pass", "failure_reason"]}
                for c in result.get("independent_sandboxed_qemu_outcomes", [])
            ],
            "independent_process_controls": result.get("independent_process_controls"),
            "independent_offline_controls": result.get("independent_offline_controls"),
            "rebuilt_artifacts": result.get("rebuilt_artifacts"),
            "current_failure": result.get("current_failure"),
            "temporary_tooling": result.get("temporary_tooling"),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0 if result["status"] == "current_source_v3_pass" else 1
    if args.current_source_check:
        result = run_blood_current_source_v2_check(
            eval_dir=EVAL_DIR,
            out_dir=out,
            toolchain_root=Path(args.toolchain_root).resolve() if args.toolchain_root else None,
            build_timeout_s=args.build_timeout_s,
            timeout_s=args.timeout_s,
            memory_mb=args.memory_mb,
            accel=args.accel,
        )
        summary = {
            "out_dir": str(out),
            "mode": "current_source_v2_check",
            "status": result["status"],
            "failure_closed": result.get("failure_closed"),
            "skipped": result.get("skipped"),
            "failure_reason": result.get("failure_reason"),
            "labels": result["labels"],
            "heavy_gate": result.get("heavy_gate"),
            "dependencies": result["dependencies"],
            "commands_executed": [
                {k: c.get(k) for k in ["label", "returncode", "timed_out", "wall_s", "log_artifact"]}
                for c in result.get("commands_executed", [])
            ],
            "boot_test_parsed": result.get("boot_test_parsed"),
            "independent_sandboxed_qemu_outcomes": [
                {k: c.get(k) for k in ["case_id", "status", "expected_exit", "observed_exit", "timed_out", "control_pass", "failure_reason"]}
                for c in result.get("independent_sandboxed_qemu_outcomes", [])
            ],
            "rebuilt_artifacts": result.get("rebuilt_artifacts"),
            "current_failure": result.get("current_failure"),
            "temporary_tooling": result.get("temporary_tooling"),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0 if result["status"] == "current_source_v2_pass" else 1
    result = run_blood_smoke_artifact_only(
        eval_dir=EVAL_DIR,
        out_dir=out,
        manifest_path=Path(args.manifest).resolve() if args.manifest else None,
        timeout_s=args.timeout_s,
        memory_mb=args.memory_mb,
        accel=args.accel,
    )
    summary = {
        "out_dir": str(out),
        "mode": result.get("mode"),
        "status": result["status"],
        "failure_closed": result.get("failure_closed"),
        "skipped": result.get("skipped"),
        "failure_reason": result.get("failure_reason"),
        "labels": result["labels"],
        "pins": result.get("pins"),
        "dependencies": {
            k: result["dependencies"].get(k)
            for k in [
                "mode", "exact_dependency_report", "blood_compiler_required", "blood_compiler_used",
                "current_sources_required", "current_sources_used", "legacy_source_required",
                "historical_artifacts_required", "legacy_source_missing_not_replaced_by_current_code",
            ]
        },
        "artifact_dependencies": result.get("artifact_dependencies"),
        "positive": {k: (result.get("positive_control") or {}).get(k) for k in ["status", "expected_exit", "observed_exit", "exit_matches_expected", "timed_out", "failure_reason", "qemu_launched"]},
        "negative_controls": [{k: c.get(k) for k in ["case_id", "status", "expected_exit", "observed_exit", "exit_matches_expected", "timed_out", "failure_reason"]} for c in result.get("negative_controls", [])],
        "classification_controls": [{k: c.get(k) for k in ["case_id", "status", "control_pass", "expected_exit", "observed_exit", "timed_out", "failure_reason"]} for c in result.get("classification_controls", [])],
        "temporary_tooling": result.get("temporary_tooling"),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if result["status"] == "blood_smoke_pass" else 1


def cmd_compare(args: argparse.Namespace) -> int:
    out = _inside_eval(args.out, "comparison output")
    left = load_run(_inside_eval(args.left, "left run dir"))
    right = load_run(_inside_eval(args.right, "right run dir"))
    result = compare_runs(
        left=left,
        right=right,
        left_group=args.left_group,
        right_group=args.right_group,
        allow_uncontrolled=args.allow_uncontrolled,
    )
    path = write_comparison(result, out)
    print(json.dumps({
        "comparison_json": str(path),
        "comparison_md": str(path.with_suffix(".md")),
        "verdict": result["verdict"],
        "comparable": result["comparability"]["comparable"],
        "reasons_not_comparable": result["comparability"]["reasons_not_comparable"],
        "paired_scored": result["paired"]["scored_pairs_compared"],
        "left_minus_right_pass_rate": result["paired"]["left_minus_right_pass_rate"],
    }, indent=2, sort_keys=True))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    path = _inside_eval(args.path, "validation path")
    if path.is_dir():
        plan_path = path / "plan.json"
        if not plan_path.exists():
            raise SystemExit(f"no plan.json in {path}")
        path = plan_path
    data = json.loads(path.read_text(encoding="utf-8"))
    validate_plan(data, config_dir=CONFIG_DIR)
    print(json.dumps({"valid": True, "kind": "plan", "path": str(path), "plan_core_sha256": data.get("plan_core_sha256")}, indent=2))
    return 0


def cmd_human_packet(args: argparse.Namespace) -> int:
    if args.family not in FAMILIES or FAMILIES[args.family].kind != "agent":
        raise SystemExit(f"human packet requires an agent family; known: {[f for f, s in FAMILIES.items() if s.kind == 'agent']}")
    out = _inside_eval(args.out, "human packet dir")
    if out.exists():
        raise SystemExit(f"human packet dir exists: {out}")
    out.mkdir(parents=True)
    workdir = out / "work"
    workdir.mkdir()
    (workdir / "home").mkdir()
    seed = args.seed
    instance_id = f"human-{args.family}-{args.index:02d}"
    rng = random.Random(int(__import__("hashlib").sha256(f"{seed}:{instance_id}".encode()).hexdigest()[:16], 16))
    fam = FAMILIES[args.family]
    params = fam.params_fn(rng, args.index)
    from .util import sha256_json, write_json

    params_hash = sha256_json(params)
    meta = prepare_fixture(args.family, params, workdir)
    (out / "operator").mkdir()
    metadata = {
        "schema_version": 1,
        "family": args.family,
        "index": args.index,
        "instance_id": instance_id,
        "spec_version": 1,
        "seed": seed,
        "params": params,
        "params_hash": params_hash,
        "fixture_files": meta.get("fixture_files", []),
        "unchanged_files": meta.get("unchanged_files", {}),
        "note": "OPERATOR-ONLY metadata (contains hidden task parameters); do not show this directory to the human participant before they finish.",
    }
    write_json(out / "operator" / "metadata.json", metadata)
    task_sheet = (
        "# Human Evaluation Task Packet\n\n"
        f"- Task id: `{instance_id}`\n"
        f"- Family: `{args.family}`\n"
        f"- Work directory: `{workdir}` (participant works only inside this directory)\n"
        f"- Time limit: {args.time_limit_minutes} minutes (record actual minutes)\n\n"
        "## Instructions\n\n"
        + meta["prompt"]
        + "\n## Outcome recording (operator fills after participant finishes)\n\n"
        "Copy `human_result_template.json` to a result path and fill:\n"
        "- `completed`: true/false (participant's claim)\n"
        "- `minutes`: active minutes spent (number, nullable)\n"
        "- `notes`: brief observations\n"
        "- `permission_failures_observed`: list of permission denials encountered\n"
        "- `blocked`: true/false + `blocked_reason` if stuck\n\n"
        "Then run: `PYTHONPATH=evaluation python3 -m bloodos_eval.cli human-ingest --packet <this packet dir> --result-json <filled json>`\n"
        "The hidden verifier runs after the participant finishes and records completion, minutes, and permission-failure correctness.\n"
    )
    (out / "TASK.md").write_text(task_sheet, encoding="utf-8")
    template = {
        "completed": True,
        "minutes": None,
        "notes": "",
        "blocked": False,
        "blocked_reason": "",
        "permission_failures_observed": [],
    }
    write_json(out / "human_result_template.json", template)
    print(json.dumps({"packet_dir": str(out), "workdir": str(workdir), "task_sheet": str(out / "TASK.md"), "result_template": str(out / "human_result_template.json"), "instance_id": instance_id, "family": args.family}, indent=2))
    return 0


def cmd_human_ingest(args: argparse.Namespace) -> int:
    result = human_ingest_result(
        eval_dir=EVAL_DIR,
        packet_dir=_inside_eval(args.packet, "human packet dir"),
        result_path=_inside_eval(args.result_json, "human result json"),
        sandbox_requested=args.sandbox,
    )
    rec = result["record"]
    print(json.dumps({
        "result_path": result["result_path"],
        "verified_completion": rec["agent"]["verified_completion"],
        "human_minutes": rec["agent"]["human_minutes"],
        "assertions": rec["assertions"],
        "stage_cleanup_verified": rec["temporary_tooling"]["stage_cleanup_verified"],
    }, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python3 -m bloodos_eval.cli", description="Independent BloodOS evaluation framework")
    sub = p.add_subparsers(dest="cmd", required=True)

    probe = sub.add_parser("probe", help="read-only environment/capability probe")
    probe.add_argument("--json", action="store_true")
    probe.add_argument("--sandbox", choices=["auto", "bwrap", "none"], default="auto")
    probe.add_argument("--harness-config")
    probe.set_defaults(func=cmd_probe)

    wl = sub.add_parser("workloads", help="list built-in workload families and dimensions")
    wl.set_defaults(func=cmd_workloads)

    plan = sub.add_parser("plan", help="create a reproducible campaign plan")
    plan.add_argument("--out", required=True)
    plan.add_argument("--target", default="host-local", help="comma-separated target ids or 'all'")
    plan.add_argument("--split", choices=["dev", "holdout", "all"], default="dev")
    plan.add_argument("--seed", default="20261226")
    plan.add_argument("--profile", default="standard")
    plan.add_argument("--families")
    plan.add_argument("--max-per-family", type=int)
    plan.add_argument("--repeats", type=int)
    plan.add_argument("--harness", default="mock-scripted")
    plan.add_argument("--harness-config")
    plan.add_argument("--holdout-key-file")
    plan.add_argument("--sandbox", choices=["auto", "bwrap", "none"], default="auto")
    plan.add_argument("--force", action="store_true")
    plan.set_defaults(func=cmd_plan)

    run = sub.add_parser("run", help="execute a plan or build/run one campaign")
    run.add_argument("--out", required=True)
    run.add_argument("--plan")
    run.add_argument("--target", default="host-local")
    run.add_argument("--split", choices=["dev", "holdout", "all"], default="dev")
    run.add_argument("--seed", default="20261226")
    run.add_argument("--profile", default="standard")
    run.add_argument("--families")
    run.add_argument("--max-per-family", type=int)
    run.add_argument("--repeats", type=int)
    run.add_argument("--harness", default="mock-scripted")
    run.add_argument("--harness-config")
    run.add_argument("--holdout-key-file")
    run.add_argument("--sandbox", choices=["auto", "bwrap", "none"], default="auto")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    qb = sub.add_parser("qemu-boot", help="bounded QEMU boot evidence adapter (fixture or configured image)")
    qb.add_argument("--out", required=True)
    qb.add_argument("--fixture", action="store_true", help="boot deterministic evaluation boot-sector fixture (NOT an OS image)")
    qb.add_argument("--mode", choices=["success", "failure", "timeout", "bad_checksum", "wrong_nonce"], default="success")
    qb.add_argument("--seed", default="20261226")
    qb.add_argument("--nonce", help="optional explicit 16-hex fixture nonce")
    qb.add_argument("--image", help="configured disk image path (explicit role required)")
    qb.add_argument("--image-role", choices=["os-image", "fixture-artifact"])
    qb.add_argument("--image-label")
    qb.add_argument("--guest-ready-marker", help="operator-supplied guest serial readiness marker for configured image")
    qb.add_argument("--guest-failure-marker")
    qb.add_argument("--drive-if", choices=["floppy", "ide"], default="floppy")
    qb.add_argument("--timeout-s", type=float, default=4.0)
    qb.add_argument("--memory-mb", type=int, default=32)
    qb.add_argument("--max-image-mb", type=int, default=64)
    qb.add_argument("--accel", choices=["tcg"], default="tcg")
    qb.set_defaults(func=cmd_qemu_boot)

    bs = sub.add_parser("blood-smoke", help="Blood payload QEMU smoke tests: historical legacy-v1 artifact-only (default) or explicit fail-closed current-source check")
    bs.add_argument("--out", required=True)
    bs.add_argument("--artifact-only", action="store_true", help="historical legacy-v1 preserved-artifact-only QEMU tests (default; no Blood rebuild)")
    bs.add_argument("--current-source-check", action="store_true", help="explicit fail-closed v2 current-source evaluation from pinned archived v2 sources (requires verified heavy_job scope; warm toolchain only)")
    bs.add_argument("--v3-current-source-check", action="store_true", help="explicit fail-closed v3 tracked-source evaluation with exact controls and signal-safe process checks (requires verified heavy_job scope; warm toolchain only)")
    bs.add_argument("--manifest", help="override historical legacy-v1 artifact manifest path (artifact-only mode)")
    bs.add_argument("--timeout-s", type=float, default=8.0)
    bs.add_argument("--memory-mb", type=int, default=64)
    bs.add_argument("--accel", choices=["tcg"], default="tcg")
    bs.add_argument("--toolchain-root", help="pinned Blood compiler/toolchain root for --current-source-check/--v3-current-source-check")
    bs.add_argument("--build-timeout-s", type=float, default=180.0)
    bs.set_defaults(func=cmd_blood_smoke)

    cmp_p = sub.add_parser("compare", help="controlled paired comparison of two runs")
    cmp_p.add_argument("left", help="left run directory")
    cmp_p.add_argument("right", help="right run directory")
    cmp_p.add_argument("--out", required=True)
    cmp_p.add_argument("--left-group")
    cmp_p.add_argument("--right-group")
    cmp_p.add_argument("--allow-uncontrolled", action="store_true")
    cmp_p.set_defaults(func=cmd_compare)

    val = sub.add_parser("validate", help="validate a plan JSON or run directory")
    val.add_argument("path")
    val.set_defaults(func=cmd_validate)

    hp = sub.add_parser("human-packet", help="prepare a human evaluation task packet")
    hp.add_argument("--family", required=True)
    hp.add_argument("--index", type=int, default=0)
    hp.add_argument("--out", required=True)
    hp.add_argument("--seed", default="20261226")
    hp.add_argument("--time-limit-minutes", type=int, default=20)
    hp.set_defaults(func=cmd_human_packet)

    hi = sub.add_parser("human-ingest", help="score and record a completed human task packet")
    hi.add_argument("--packet", required=True)
    hi.add_argument("--result-json", required=True)
    hi.add_argument("--sandbox", choices=["auto", "bwrap", "none"], default="auto")
    hi.set_defaults(func=cmd_human_ingest)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
