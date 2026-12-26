#!/usr/bin/env python3
"""CLI for the clean-stage/invariant audit (no compiler)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import candidate_lib as cl  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--lane", default=str(LANE))
    parser.add_argument("--stage")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    stage = Path(args.stage).resolve() if args.stage else None
    result = cl.audit_stage(root, lane, stage)
    if result["errors"]:
        for err in result["errors"]:
            print(f"FAIL {err}", file=sys.stderr)
        return 1
    print(
        "stage-audit: PASS "
        f"dependencies={sorted(cl.STAGE_DEPENDENCIES)} "
        f"tests={len(result['test_names'])} "
        f"wake_checks={sum(1 for _, ok, _ in result['checks'] if ok)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
