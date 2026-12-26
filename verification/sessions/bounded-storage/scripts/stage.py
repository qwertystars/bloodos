#!/usr/bin/env python3
"""Build and verify clean isolated per-variant staging for the comparison lane."""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402


def main() -> int:
    comp = lib.load_manifest()
    if lib.WORK != lib.ROOT / "verification" / "sessions" / "bounded-storage" or lib.WORK.is_symlink():
        print("stage: unexpected or symlinked work directory", file=sys.stderr)
        return 2
    entries = lib.build_stage(comp)
    failures = lib.verify_stage(comp)
    inventory, discovery_failures = lib.expected_test_inventory(comp)
    failures.extend(discovery_failures)
    manifest_sha = lib.stage_manifest_sha()
    lines = [
        f"stage_root={lib.STAGE.relative_to(lib.ROOT)}",
        f"manifest_sha256={manifest_sha}",
        f"files={len(entries)}",
    ]
    recon = comp.get("reconciliation", {})
    if recon:
        lines.append(
            f"baseline_tests={recon.get('baseline_expected_tests')} "
            f"integrated_tests={recon.get('integrated_expected_tests')}"
        )
    for variant in comp["variants"]:
        name = variant["name"]
        inv = inventory.get(name, {})
        lines.append(
            f"variant={name} files={len(variant['files'])} "
            f"tests={inv.get('discovered_total', 0)} expected={variant['expected_tests']}"
        )
    if failures:
        for failure in failures:
            lines.append(f"FAIL {failure}")
        (lib.EVIDENCE / "staging.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("\n".join(lines))
        return 1
    lines.append("PASS clean isolated variant staging and fixture discovery")
    lines.append("SCOPE static staging only; no Blood compiler/test execution")
    (lib.EVIDENCE / "staging.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
