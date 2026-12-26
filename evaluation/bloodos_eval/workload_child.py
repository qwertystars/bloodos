"""Entry point executed inside the sandbox/process boundary for python workloads."""

from __future__ import annotations

import json
import os
import sys
import traceback


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python3 -m bloodos_eval.workload_child <family>", file=sys.stderr)
        return 2
    family = sys.argv[1]
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        print("invalid workload payload", file=sys.stderr)
        return 2
    params = payload.get("params", {})
    ctx = {
        "sandbox_mode": payload.get("sandbox_mode"),
        "profile_scale": payload.get("profile_scale", 1.0),
        "timeout_s": payload.get("timeout_s"),
    }
    try:
        from bloodos_eval.workload_impl import dispatch

        result = dispatch(family, params, ctx)
        result["family"] = family
        result["euid"] = os.geteuid() if hasattr(os, "geteuid") else None
        print("BLOOD_EVAL_RESULT_JSON:" + json.dumps(result, sort_keys=True))
        return 0
    except Exception:  # noqa: BLE001
        tb = traceback.format_exc()
        print(tb, file=sys.stderr)
        print("BLOOD_EVAL_RESULT_JSON:" + json.dumps({"family": family, "assertions": [], "metrics": {}, "error": "uncaught_exception", "traceback_tail": tb[-800:]}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
