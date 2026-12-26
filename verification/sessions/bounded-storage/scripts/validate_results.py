#!/usr/bin/env python3
"""Validate gated comparison results and refuse missing, malformed, stale, or unexpected outcomes."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402
import snapshot_lib as snap  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--results",
        default=str(lib.EVIDENCE / "gated" / "results.json"),
        help="result JSON path (default: evidence/gated/results.json)",
    )
    args = parser.parse_args()
    comp = lib.load_manifest()
    expected = lib.load_outcomes()
    try:
        pins = lib.load_pins()
    except FileNotFoundError:
        print("REFUSE missing_pins: pins.json does not exist", file=sys.stderr)
        return 2
    current_compiler = lib.current_compiler()
    if current_compiler is None or current_compiler != pins.get("compiler"):
        print(
            "REFUSE compiler_mismatch: current pinned Blood 0.0.23 identity differs from pins.json",
            file=sys.stderr,
        )
        return 2
    snapshot_failures = snap.verify_snapshot(lib.WORK, lib.ROOT)
    if snapshot_failures:
        print(
            "REFUSE stale_contract: snapshot verification failed: "
            + "; ".join(snapshot_failures[:5]),
            file=sys.stderr,
        )
        return 2
    try:
        current_inputs = lib.collect_inputs(comp)
    except (OSError, ValueError) as exc:
        print(f"REFUSE stale_inputs: {exc}", file=sys.stderr)
        return 2
    if pins.get("inputs_sha256") != current_inputs:
        print("REFUSE stale_inputs: current inputs differ from pins.json", file=sys.stderr)
        return 2
    stage_failures = lib.verify_stage(comp)
    if stage_failures:
        print(
            "REFUSE stale_stage: staged bytes differ from current manifest: "
            + "; ".join(stage_failures[:5]),
            file=sys.stderr,
        )
        return 2
    _inventory, discovery_failures = lib.expected_test_inventory(comp)
    if discovery_failures:
        print(
            "REFUSE stale_stage: fixture discovery failed: "
            + "; ".join(discovery_failures[:5]),
            file=sys.stderr,
        )
        return 2
    policy_failures = lib.verify_stage_policy(comp, expected)
    if policy_failures:
        print(
            "REFUSE cross_policy: staged policy isolation failed: "
            + "; ".join(policy_failures[:5]),
            file=sys.stderr,
        )
        return 2
    stage_sha = lib.stage_manifest_sha()
    path = Path(args.results)
    refusals = lib.validate_results_file(
        path,
        comp,
        expected,
        pins,
        current_inputs,
        stage_sha,
    )
    if refusals:
        for refusal in refusals:
            print(f"REFUSE {refusal}")
        return 2
    print(
        "ACCEPT fresh PASS results: input, stage, compiler, variant, count, and classification bindings match"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
