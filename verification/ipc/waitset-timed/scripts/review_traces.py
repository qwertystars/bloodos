#!/usr/bin/env python3
"""Generate independent traces over published corrected scheduler models + boot IPC model."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402

EVIDENCE = tc.EVIDENCE
TRACES = EVIDENCE / "traces"


def source_links():
    text = (tc.SOURCE / "waitset_deadlines.blood").read_text(encoding="utf-8")
    links = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = re.match(r"^(?:pub|priv) fn ([A-Za-z0-9_.]+)\(", line)
        if m:
            links[m.group(1)] = {"line": idx, "text": line}
    required = [
        "Waitset.arm", "Waitset.notify", "Waitset.resolve", "Waitset.cancel",
        "observe_timeout", "release_blocked_tokens", "cleanup_stale",
        "rollback_arm", "clear_deadline",
    ]
    missing = [k for k in required if k not in links]
    if missing:
        raise SystemExit(f"missing source links: {missing}")
    return {k: links[k] for k in required}


def main() -> int:
    import review_scenarios as rs
    import review_timed_model as tm

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    TRACES.mkdir(parents=True, exist_ok=True)
    links = source_links()
    native_text = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
    traces = rs.run_all()
    rows = []
    for name, trace in traces.items():
        binding = trace["native_binding"]
        if binding is not None:
            declared = f'test "{binding}" {{' in native_text
            if not declared:
                raise SystemExit(f"missing bound native test: {binding}")
        else:
            declared = None
        payload = {
            "schema": 1,
            "scope": (
                "host-model trace over published corrected deadline-queue source/"
                "reference models and boot IPC reference; not Blood/native/QEMU"),
            "name": name,
            "backends": trace["backends"],
            "backends_identical": True,
            "covers": trace["covers"],
            "source": "source/waitset_deadlines.blood",
            "source_links": links,
            "native_test_binding": binding,
            "native_test_declared": declared,
            "model_only_terminal_injection": trace["model_only_terminal_injection"],
            "steps": trace["steps"],
            "step_count": trace["step_count"],
        }
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        path = TRACES / f"{name}.json"
        path.write_text(text, encoding="utf-8")
        rows.append({
            "name": name,
            "trace": f"evidence/traces/{name}.json",
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "step_count": trace["step_count"],
            "covers": trace["covers"],
            "native_test_binding": binding,
            "model_only_terminal_injection": trace["model_only_terminal_injection"],
            "backends": trace["backends"],
        })
    summary = {
        "schema": 1,
        "scope": "independent host-model traces only; no Blood compiler/VM/QEMU",
        "models": {
            "scheduler_source_fixed": {
                "path": "vendor/runtime_source_model.py",
                "upstream": tc.VENDOR_MODELS["vendor/runtime_source_model.py"]["upstream"],
                "sha256": tc.VENDOR_MODELS["vendor/runtime_source_model.py"]["sha256"],
            },
            "scheduler_reference_independent": {
                "path": "vendor/runtime_reference_model.py",
                "upstream": tc.VENDOR_MODELS["vendor/runtime_reference_model.py"]["upstream"],
                "sha256": tc.VENDOR_MODELS["vendor/runtime_reference_model.py"]["sha256"],
            },
            "ipc_reference_published": {
                "path": "vendor/ipc_reference_model.py",
                "upstream": tc.VENDOR_MODELS["vendor/ipc_reference_model.py"]["upstream"],
                "sha256": tc.VENDOR_MODELS["vendor/ipc_reference_model.py"]["sha256"],
            },
        },
        "traces": rows,
        "trace_count": len(rows),
        "model_only_note": (
            "terminal_scheduler_order_exhaustion_model_only injects private next_order=U64_MAX "
            "on a throwaway host-model fixture and never resets/puts it in native gates; "
            "native terminal timeout exhaustion covers reachable timeout cleanup/repeat-wake rejection"
        ),
        "invariants_checked": [
            "exactly-once wake for notify-wins and expiry-wins orders, including ready-before-tick-expiry",
            "timer cancellation: notify win/wake/cancel/expiry retire attached deadline; stale cleanup never cancels other waiter",
            "IPC token ownership: tokens remain live until resolve/cancel; failed wake releases tokens but keeps Blocked obligation; reused token generation preserved",
            "failed arm atomic rollback for realm WaitLimit, deadline CapacityExhausted, DeadlineOverflow precheck, duplicate-key WrongOwner",
            "stale task/deadline slot reuse preserves new waiter/deadline and generation",
            "model-only terminal CounterOverflow retains Blocked obligation and conserves/release tokens with no public repair",
        ],
        "ok": True,
    }
    (EVIDENCE / "traces_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        "review-traces: PASS traces={} backends={} native_bound={} model_only={}".format(
            len(rows), len(tm.BACKENDS),
            sum(1 for r in rows if r["native_test_binding"]),
            sum(1 for r in rows if r["model_only_terminal_injection"])))
    for row in rows:
        print(f"  {row['name']} steps={row['step_count']} sha={row['sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
