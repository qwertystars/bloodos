#!/usr/bin/env python3
"""Preserve earliest failure classes in host-model differential form.

Baseline and review-patch models are explicit fault fixtures over the local
pipe model; corrected model is the transliteration of the staged Blood source.
This is host-model evidence only, not Blood execution or historical source-error
fabrication.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402
import scenarios  # noqa: E402

SUBSET = [
    "atomic_small_write_and_backpressure",
    "close_write_drains_then_eof",
    "close_read_broken_pipe",
    "close_preserves_lineage_and_ancestor_revocation",
]


def run_subset(pipe_cls):
    out = []
    for name in SUBSET:
        try:
            rec = scenarios.run_scenario(name, pipe_cls)
            out.append({"scenario": name, "status": "PASS", "steps": rec["step_count"]})
        except AssertionError as err:
            out.append({"scenario": name, "status": "FAIL", "reason": str(err)})
        except Exception as err:  # noqa: BLE001
            out.append({
                "scenario": name,
                "status": "FAIL",
                "reason": f"{err.__class__.__name__}: {getattr(err, 'kind', str(err))}",
            })
    return out


def main() -> int:
    baseline = run_subset(pm.BaselinePipe)
    review = run_subset(pm.ReviewPatchPipe)
    corrected = run_subset(pm.CorrectedPipe)

    lines = []
    for label, rows in [("baseline", baseline), ("review-patch", review), ("corrected", corrected)]:
        lines.append(f"model: {label}")
        for row in rows:
            if row["status"] == "PASS":
                lines.append(f"PASS {row['scenario']}")
            else:
                lines.append(f"FAIL {row['scenario']}: {row['reason']}")
        lines.append("")

    def fails(rows, scenario):
        return any(r["scenario"] == scenario and r["status"] == "FAIL" for r in rows)

    def passes(rows, scenario):
        return any(r["scenario"] == scenario and r["status"] == "PASS" for r in rows)

    classifications = {
        "baseline": {
            "atomic_small_write_and_backpressure":
                "small write partially wrote free bytes instead of failing Backpressure atomically",
            "close_write_drains_then_eof":
                "closing the last write handle dropped buffered bytes instead of draining then EOF",
            "close_read_broken_pipe":
                "write after the last read handle closed succeeded instead of BrokenPipe",
            "close_preserves_lineage_and_ancestor_revocation":
                "close cleared live child parent links, preserving the pre-fix close-detach defect",
        },
        "review-patch": {
            "close_write_drains_then_eof":
                "atomic small writes fixed, but write close still dropped buffered bytes",
            "close_read_broken_pipe":
                "atomic small writes fixed, but write after read close still succeeded",
            "close_preserves_lineage_and_ancestor_revocation":
                "atomic small writes fixed, but close still cleared live child parent links",
        },
        "corrected": {
            "failure_classes":
                "all preserved baseline/review failure classes corrected: atomic small writes, "
                "drain-before-EOF, BrokenPipe after read close, and close-detach lineage",
        },
    }

    ok = (
        all(fails(baseline, s) for s in SUBSET)
        and passes(review, "atomic_small_write_and_backpressure")
        and all(fails(review, s) for s in SUBSET if s != "atomic_small_write_and_backpressure")
        and all(passes(corrected, s) for s in SUBSET)
    )
    preserved = sum(1 for rows in (baseline, review) for r in rows if r["status"] == "FAIL")
    lines.append(f"result: {'PASS' if ok else 'FAIL'} preserved_failures={preserved}")
    payload = {
        "schema": 1,
        "scope": "host-model differential over local pipe model; not Blood/native/QEMU evidence",
        "baseline": baseline,
        "review_patch": review,
        "corrected": corrected,
        "classifications": classifications,
        "preserved_failures": preserved,
        "ok": ok,
    }
    evidence = LANE / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "earliest_failures.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    text = "\n".join(lines) + "\n"
    (evidence / "earliest_failures.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
