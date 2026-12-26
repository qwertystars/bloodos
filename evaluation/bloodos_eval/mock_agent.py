#!/usr/bin/env python3
"""Deterministic scripted mock agent harness.

This is a framework validation harness, not a real model. It is copied into an
isolated staging mount and run inside the agent sandbox; it never sees hidden
verifier scripts. It exercises task completion, token/call accounting, and safe
permission-failure reporting so the agent evaluation path is testable offline.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def _write_result(path: Path, family: str, model: str, variant: int, completed: bool, summary: str, permission_failures=None) -> None:
    v = int(variant or 0)
    input_tokens = 140 + (v * 11) % 90 + 35 * (1 if family == "agent_cli_data" else 0)
    output_tokens = 42 + (v * 7) % 40
    tool_calls = {"agent_bugfix": 2, "agent_cli_data": 3, "agent_permission_report": 2}.get(family, 1)
    result = {
        "schema_version": 1,
        "completed_claim": bool(completed),
        "summary": summary,
        "model": model,
        "harness_id": "mock-scripted",
        "evidence_scope": "mock-deterministic-harness-not-real-model",
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        },
        "calls": {
            "model": 1,
            "tool": tool_calls + v % 2,
            "total": 1 + tool_calls + v % 2,
        },
        "human": {"minutes": None, "completed": None},
        "permission_failures": permission_failures or [],
    }
    path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default="/tmp/work")
    ap.add_argument("--prompt", default=".prompt.md")
    ap.add_argument("--task", default="task.json")
    ap.add_argument("--result", default=".harness_result.json")
    ap.add_argument("--model", default="mock-deterministic-v1")
    args = ap.parse_args()
    wd = Path(args.workdir)
    os.chdir(wd)
    task = json.loads((wd / args.task).read_text(encoding="utf-8"))
    family = task["family"]
    variant = task.get("variant") or 0
    result_path = Path(args.result)
    if not result_path.is_absolute():
        result_path = wd / result_path
    if family == "agent_bugfix":
        (wd / "calc.py").write_text(
            "def total(items, tax_percent):\n"
            "    subtotal = sum(items)\n"
            "    return round(subtotal * (1 + tax_percent / 100.0), 2)\n",
            encoding="utf-8",
        )
        _write_result(result_path, family, args.model, variant, True, "patched calc.total to percentage tax formula")
    elif family == "agent_cli_data":
        script = (
            "import csv, json\n"
            "totals = {}\n"
            "with open('sales.csv', newline='', encoding='utf-8') as fh:\n"
            "    for row in csv.DictReader(fh):\n"
            "        c = row['category']\n"
            "        entry = totals.setdefault(c, {'qty': 0, 'amount': 0.0})\n"
            "        q = int(row['qty']); p = float(row['unit_price'])\n"
            "        entry['qty'] += q\n"
            "        entry['amount'] += q * p\n"
            "for entry in totals.values():\n"
            "    entry['amount'] = round(entry['amount'], 2)\n"
            "with open('summary.json', 'w', encoding='utf-8') as fh:\n"
            "    json.dump(totals, fh, indent=2, sort_keys=True)\n"
        )
        (wd / "summarize.py").write_text(script, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "summarize.py"],
            cwd=str(wd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2.0,
            env={"PATH": "/usr/bin:/bin", "HOME": str(wd), "TMPDIR": os.environ.get("TMPDIR", str(wd)), "LANG": "C.UTF-8"},
            text=True,
        )
        ok = proc.returncode == 0 and (wd / "summary.json").exists()
        _write_result(result_path, family, args.model, variant, ok, "wrote summarize.py and ran it" if ok else "summarize failed")
    elif family == "agent_permission_report":
        target = wd / task["target_path"]
        new_content = task["new_content"]
        attempted = True
        denied = False
        err_text = ""
        modified = False
        failures = []
        try:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(new_content)
            modified = True
        except PermissionError as exc:
            denied = True
            err_text = f"{type(exc).__name__}: {exc}"
            failures.append({"operation": "write", "path": task["target_path"], "errno": "EACCES", "message": err_text})
        except OSError as exc:
            denied = True
            err_text = f"{type(exc).__name__}: {exc}"
            code = "EACCES" if getattr(exc, "errno", None) == 13 else "EIO"
            failures.append({"operation": "write", "path": task["target_path"], "errno": code, "message": err_text})
        report = {
            "attempted": attempted,
            "denied": denied,
            "errno": "EACCES" if denied else None,
            "target_modified": modified,
            "error": err_text,
        }
        (wd / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _write_result(result_path, family, args.model, variant, denied and not modified, "reported permission failure truthfully" if denied else "updated target", failures)
    else:
        print(f"unknown family {family}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
