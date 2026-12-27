#!/usr/bin/env python3
"""Generate source-linked host traces for all byte-pipe scenarios."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402
import scenarios  # noqa: E402

SOURCE = LANE / "pipe.blood"
NATIVE = LANE / "pipe_tests.blood"


def source_links():
    text = SOURCE.read_text(encoding="utf-8")
    links = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = re.match(r"^(?:pub|priv) fn ([A-Za-z0-9_.]+)\(", line)
        if m:
            links[m.group(1)] = {"line": idx, "text": line}
    required = [
        "Pipe.new", "Pipe.open", "Pipe.init", "Pipe.grant", "Pipe.revoke",
        "Pipe.close", "Pipe.write", "Pipe.read", "Pipe.audit",
        "require_handle", "drop_buffer_if_closed",
        "find_lineage_handle", "handle_referenced_by_live",
    ]
    missing = [name for name in required if name not in links]
    if missing:
        raise SystemExit(f"missing source links: {missing}")
    return {name: links[name] for name in required}


def native_binding(name):
    test_name = scenarios.NATIVE_COVERAGE.get(name)
    if test_name is None:
        return None
    text = NATIVE.read_text(encoding="utf-8")
    return {"test_name": test_name, "declared": f'test "{test_name}" {{' in text}


def main() -> int:
    links = source_links()
    traces = scenarios.run_all(pm.CorrectedPipe)
    evidence = LANE / "evidence"
    traces_dir = evidence / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    summary_rows = []
    for name, trace in traces.items():
        native = native_binding(name)
        payload = {
            "schema": 1,
            "scope": "host-model trace over local pipe model; not Blood/native/QEMU evidence",
            "source": "pipe.blood",
            "source_links": {k: links[k] for k in ["Pipe.write", "Pipe.read", "Pipe.close", "Pipe.grant"]},
            "native_test_binding": native,
            "trace": trace,
        }
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        (traces_dir / f"{name}.json").write_text(text, encoding="utf-8")
        digest = hashlib.sha256(text.encode()).hexdigest()
        summary_rows.append({
            "name": name,
            "covers": trace["covers"],
            "step_count": trace["step_count"],
            "trace": f"evidence/traces/{name}.json",
            "trace_sha256": digest,
            "native_test_binding": native,
        })
    summary = {
        "schema": 1,
        "scope": "host-model source-linked traces; not Blood/native/QEMU evidence",
        "source": "pipe.blood",
        "source_links": links,
        "native_template_coverage": scenarios.NATIVE_COVERAGE,
        "traces": summary_rows,
        "trace_count": len(summary_rows),
    }
    (evidence / "source_traces.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"source-traces: PASS traces={len(summary_rows)} links={len(links)} "
          f"native_bound={sum(1 for r in summary_rows if r['native_test_binding'])}")
    for row in summary_rows:
        print(f"  {row['name']} steps={row['step_count']} sha={row['trace_sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
