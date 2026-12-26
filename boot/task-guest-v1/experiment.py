#!/usr/bin/env python3
"""Portable host-static scheduler/IPC overlay experiment.

Reads only checked-out published inputs, preserved version pins, this lane's
overlay/tools/sanitized runtime evidence, and checkout `.bloodos` scratch.
Verifies pins, preserved v3/v2/legacy pins, clean stage provenance, exact
startup-tail/emitter/guest/artifact parity with the frozen gated runtime run,
the independent deterministic scheduler/IPC event model, ELF/static-stack
audits, recorded-only overlay canaries, and conservative static-stack UNKNOWN.

No compiler, emitter build, QEMU, heavy scope, network, sibling-lane reads, or
Git writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tools"))
import task_lib as tl  # noqa: E402
import blood_model  # noqa: E402
import elf_audit  # noqa: E402


def output_path(lane: Path, out: str | None) -> Path | None:
    if not out:
        return None
    p = Path(out)
    if not p.is_absolute():
        p = lane / p
    p = p.resolve(strict=False)
    tl.require(p.is_relative_to(lane.resolve()), "output path must stay inside task lane")
    return p


def run_stackcheck(root: Path, lane: Path, stage: Path, pins: dict) -> dict:
    payload = stage / "workspace/overlay/guest/artifacts/guest-tasks-payload.elf"
    layout = stage / "workspace/overlay/stack/v3-guest.json"
    payload_sha = pins["overlay_files"]["guest/artifacts/guest-tasks-payload.elf"]
    scratch = root / tl.SCRATCH_REL / "tmp"
    tl.require(not scratch.is_symlink(), "scratch path must not be a symlink")
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="stack-", dir=scratch) as td:
            json_path = Path(td) / "stack.json"
            cmd = [
                sys.executable, "-B", str(lane / "tools/stackcheck.py"),
                str(payload), "--layout", str(layout),
                "--expect-sha256", payload_sha, "--json", str(json_path),
            ]
            env = dict(os.environ)
            env.update({"PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": td, "TMP": td, "TEMP": td})
            env.pop("BLOOD_CACHE_DIR", None)
            env.pop("BLOOD_PKG_CACHE", None)
            proc = subprocess.run(
                cmd, cwd=root, env=env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            )
            tl.require(proc.returncode != -9 and proc.returncode != 137,
                       "stackcheck killed by signal (refused)")
            tl.run_exit_status(proc.returncode, 2, "stackcheck")
            tl.require(json_path.is_file() and not json_path.is_symlink(),
                       "stackcheck JSON output missing")
            result = tl.load_json(json_path)
            return tl.verify_stack_unknown(result, payload_sha)
    finally:
        # TemporaryDirectory removes only its own subdirectory; the caller owns
        # cleanup of the checked-out `.bloodos/work/team-task-integration` scratch.
        pass


def run_experiment(root: Path, lane: Path) -> dict:
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    pins = tl.load_json(tl.safe_path(lane, "pins.json", label="pins.json"))
    counts = tl.verify_layout_and_pins(root, lane, pins)
    strict = tl.validate_strict_sources(tl.overlay_dir(lane))
    runtime = tl.verify_runtime_evidence(root, lane, pins)
    parity = tl.verify_parity(root, lane, pins)
    stage_info = tl.verify_stage(root, lane, pins)
    stage = lane / "stage"
    workspace = stage / "workspace"

    patch_files = tl.verify_integration_patch(tl.overlay_dir(lane))
    tl.require(patch_files == tl.EXPECTED["integration_patch_files"],
               "integration patch file count mismatch")

    # Deterministic reference model over actual published scheduler/IPC and overlay guest config.
    guest_source = workspace / "overlay/guest/source/guest"
    sources = blood_model.run_actual_sources(workspace, guest_source)
    semantic = {
        "events": sources["events"],
        "assertions": sources["assertions"],
        "scheduler_anchors": sources["scheduler_anchors"],
        "ipc_anchors": sources["ipc_anchors"],
        "guest_anchors": sources["guest_anchors"],
    }
    expected_semantic = {
        k: tl.EXPECTED["semantic_model"][k]
        for k in ("events", "assertions", "scheduler_anchors", "ipc_anchors", "guest_anchors")
    }
    tl.require(semantic == expected_semantic,
               "scheduler/IPC semantic model summary differs from pinned expectation")
    trace_sha = hashlib.sha256(
        json.dumps(sources["trace"], sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()

    # Independent ELF geometry, instruction-boundary/syscall audit, and frame-stack model.
    art = workspace / "overlay/guest/artifacts"
    geometry = {
        "guest": elf_audit.check_image(art / "guest-tasks-image.elf",
                                       art / "guest-tasks-payload.elf"),
        "guard": elf_audit.check_image(art / "guest-guard-image.elf",
                                       art / "guest-guard-payload.elf"),
    }
    tl.require(geometry == tl.EXPECTED["artifact_geometry"],
               "overlay artifact geometry differs from pinned expectation")
    scans = {
        "guest-tasks": elf_audit.syscall_boundary_audit(art / "guest-tasks-payload.elf"),
        "guest-guard": elf_audit.syscall_boundary_audit(art / "guest-guard-payload.elf"),
    }
    tl.require(scans == tl.EXPECTED["scans"],
               "overlay payload decode/syscall scans differ from pinned expectation")
    static_stack = elf_audit.static_stack_analysis(art / "guest-tasks-payload.elf")
    tl.require(static_stack == tl.EXPECTED["oracle_static_stack"],
               "oracle static frame-stack model differs from pinned expectation")

    canary = tl.verify_recorded_canary_evidence(
        workspace / "overlay", pins, geometry, scans, static_stack)

    stack_unknown = run_stackcheck(root, lane, stage, pins)
    runtime_bounds = canary["qemu"]["stack_measured_bounds"]
    known_bound = stack_unknown["known_allocation_lower_bound_bytes"]
    tl.require(runtime_bounds[0] <= known_bound <= runtime_bounds[1],
               "known static allocation bound outside recorded runtime bucket")
    tl.require(stack_unknown["status"] == "UNKNOWN"
               and stack_unknown["full_stack_safety_pass"] is False,
               "static stack status must remain honest UNKNOWN, never PASS")
    tl.require(runtime["static_stack"]["status"] == "UNKNOWN"
               and runtime["static_stack"]["full_stack_safety_pass"] is False,
               "frozen runtime static stack status must remain honest UNKNOWN")
    tl.require(runtime["canary_does_not_resolve_static_unknown"] is True,
               "runtime canary must not resolve static stack UNKNOWN")

    qemu_obs = runtime["qemu_observable"]
    result = {
        "schema": 1,
        "type": "task_guest_v1_experiment",
        "status": "PASS",
        "scope": (
            "portable opt-in host-static scheduler/IPC overlay over published inputs + "
            "explicit overlay, reconciled with frozen sanitized team-task-runtime gated "
            "QEMU 10.2.1 evidence; QEMU is not re-executed here and no booted-OS, kernel "
            "enforcement, stack-safety, security, hardware, or release claim is made"
        ),
        "inputs": {
            "pins_sha256": tl.sha256(lane / "pins.json"),
            "counts": counts,
            "stage_manifest_sha256": stage_info["manifest_sha256"],
            "stage_entries": stage_info["entries"],
            "strict_sources": strict,
            "integration_patch": {"files": patch_files, "exact": True},
            "published_files": pins["published_files"],
            "preserved_files": pins["preserved_files"],
            "overlay_files": pins["overlay_files"],
            "tool_files": pins["tool_files"],
            "runtime_evidence_files": pins["runtime_evidence_files"],
            "runtime_manifest_sha256": pins["runtime_manifest_sha256"],
        },
        "runtime_evidence": runtime,
        "parity": parity,
        "semantic_model": {
            **semantic,
            "trace_sha256": trace_sha,
            "scope": (
                "deterministic Python reference model bound to actual published sources; "
                "50 events / 78 assertions are model-generated checks, not QEMU runtime "
                "observables and not a unique guest-code trace"
            ),
            "qemu_observable": False,
        },
        "artifacts": {
            "geometry": geometry,
            "scans": scans,
            "oracle_static_stack": static_stack,
        },
        "recorded_overlay_canary_evidence": {
            "source": "frozen overlay/guest/evidence recorded before this integration",
            "qemu_version": canary["qemu"]["qemu_version"],
            "statuses": canary["qemu"]["statuses"],
            "guest_status": canary["qemu"]["guest_status"],
            "stack_bucket_bytes": canary["qemu"]["stack_bucket_bytes"],
            "stack_measured_bounds": canary["qemu"]["stack_measured_bounds"],
            "runtime_headroom_upper_bound_bytes":
                canary["runtime_headroom_upper_bound_bytes"],
            "static_headroom_bytes": canary["static_headroom_bytes"],
            "recorded_boot_emit_sha256": canary["recorded_boot_emit_sha256"],
            "recorded_only": True,
            "qemu_reexecuted": False,
            "artifact_log_verified": True,
            "results_verified": True,
            "check_evidence_verified": True,
            "observable_scope": canary["observable_scope"],
        },
        "qemu_observable_evidence": {
            "source": (
                "frozen sanitized team-task-runtime gated passing run "
                "(warm-toolchain QEMU 10.2.1, self-run; not independently rerun here)"
            ),
            "strict_boot_emit_sha256": runtime["strict_boot_emit_sha256"],
            "recorded_overlay_relaxed_boot_emit_sha256":
                runtime["recorded_overlay_boot_emit_sha256"],
            "qemu_version": qemu_obs["qemu_version"],
            "statuses": qemu_obs["statuses"],
            "guest_status": qemu_obs["guest_status"],
            "stack_bucket_bytes": qemu_obs["stack_bucket_bytes"],
            "stack_measured_bounds": qemu_obs["stack_measured_bounds"],
            "runtime_headroom_upper_bound_bytes":
                qemu_obs["runtime_headroom_upper_bound_bytes"],
            "observes": qemu_obs["observes"],
            "does_not_observe": qemu_obs["does_not_observe"],
            "qemu_event_trace": None,
            "model_events_not_qemu_observable": {
                "events": semantic["events"],
                "assertions": semantic["assertions"],
                "source": "host-static Python reference model",
            },
        },
        "static_stack": {
            **stack_unknown,
            "separation": "UNKNOWN static status is independent of runtime QEMU canaries",
            "runtime_canary_resolves_static_unknown": False,
        },
        "separation": {
            "model_vs_qemu": (
                "the 50-event/78-assertion trace is host-static reference-model output; "
                "QEMU observations are limited to version and normal exit-status tokens"
            ),
            "canary_vs_static_stack": (
                "runtime canary exit bucket 12289..12800 B does not resolve the "
                "conservative static stack UNKNOWN"
            ),
            "recorded_overlay_vs_fresh_runtime": (
                "recorded overlay canary logs cite relaxed/older boot-emit b8b3; the "
                "frozen gated runtime rebuilt strict boot-emit 765879 with byte-identical "
                "guest/guard artifacts and sources"
            ),
        },
        "nonclaims": [
            "no compiler/emitter build, Blood VM execution, or QEMU re-execution in this runner",
            "recorded overlay canaries and frozen runtime evidence are verified structurally only",
            "the 50-event model is host-static and not a QEMU observable event log",
            "static stack status remains UNKNOWN; runtime canaries never resolve it",
            "no booted-OS, kernel enforcement, preemption, security isolation, hardware, "
            "stack-safety, or release claim",
        ],
    }
    return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(HERE.parents[1]))
    ap.add_argument("--lane", default=str(HERE))
    ap.add_argument("--out", default="evidence/experiment.json")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    try:
        result = run_experiment(root, lane)
        out = output_path(lane, args.out)
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        c = result["recorded_overlay_canary_evidence"]
        q = result["qemu_observable_evidence"]
        print(f"experiment: PASS scope=portable-host-static+reconciled-evidence "
              f"events={result['semantic_model']['events']} "
              f"assertions={result['semantic_model']['assertions']} "
              f"startup_tail={result['inputs']['strict_sources']['startup_tail_instructions']}u64 "
              f"strict_emit={q['strict_boot_emit_sha256'][:8]} "
              f"recorded_overlay_emit={c['recorded_boot_emit_sha256'][:8]} "
              f"static_stack={result['static_stack']['status']} "
              f"qemu_statuses={q['statuses']} qemu_reexecuted_here=False")
        return 0
    except (tl.ReleaseError, OSError, ValueError, KeyError,
            blood_model.SourceError, blood_model.ModelError,
            blood_model.GuestAssertionError, elf_audit.ElfError,
            subprocess.SubprocessError) as exc:
        print(f"experiment: FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
