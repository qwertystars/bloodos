#!/usr/bin/env python3
"""Reproduce the frozen close-detach defect, retain the failure, and verify the fix.

`CloseDetachPipe` preserves the pre-fix close semantics explicitly as a fault
fixture; `CorrectedPipe` is the fixed host model mirroring `pipe.blood`.
Host-model/static evidence only; no Blood compiler/native run.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
EVIDENCE = LANE / "evidence"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_case(model_cls):
    root_task, alice, bob = 1, 2, 3
    p, root = model_cls.new(root_task, 16)
    a = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    b = p.grant(alice, a, bob, pm.Rights.receive_only())
    p.close(alice, a)
    observed = {
        "after_close_A": {
            "A": {"state": p.handles[a[0] - 1].state,
                  "parent": "root" if p.handles[a[0] - 1].parent == root else None},
            "B": {"state": p.handles[b[0] - 1].state,
                  "parent": "A" if p.handles[b[0] - 1].parent == a else None},
        },
        "after_revoke_B": {},
    }
    try:
        revoked = p.revoke(root_task, b)
        observed["after_revoke_B"] = {
            "revoke_result": "Ok",
            "revoke_revoked_count": revoked,
            "B": {"state": p.handles[b[0] - 1].state},
        }
        err = None
    except Exception as exc:  # frozen model has its own PipeError class
        kind = getattr(exc, "kind", None)
        if kind is None:
            raise
        observed["after_revoke_B"] = {
            "revoke_result": kind,
            "revoke_revoked_count": 0,
            "B": {"state": p.handles[b[0] - 1].state},
        }
        err = kind
    observed["audit_count"] = p.audit()["count"]
    return observed, err


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    fixture = LANE / "fixture"
    expected_current = json.loads(
        (fixture / "expected-current.json").read_text(encoding="utf-8")
    )
    expected_intended = json.loads(
        (fixture / "expected-intended.json").read_text(encoding="utf-8")
    )

    legacy_observed, legacy_err = run_case(pm.CloseDetachPipe)
    legacy_matches_current = (
        legacy_observed["after_close_A"] == expected_current["after_close_A"]
        and legacy_observed["after_revoke_B"]["revoke_result"] ==
            expected_current["after_revoke_B"]["revoke_result"]
        and legacy_observed["after_revoke_B"]["revoke_revoked_count"] == 0
        and legacy_observed["after_revoke_B"]["B"]["state"] == "Live"
    )
    legacy_fails_intended = (
        legacy_observed["after_close_A"] != expected_intended["after_close_A"]
        or legacy_err is not None
    )

    fixed_observed, fixed_err = run_case(pm.CorrectedPipe)
    fixed_matches_intended = (
        fixed_err is None
        and fixed_observed["after_close_A"] == expected_intended["after_close_A"]
        and fixed_observed["after_revoke_B"]["revoke_result"] == "Ok"
        and fixed_observed["after_revoke_B"]["revoke_revoked_count"] == 1
        and fixed_observed["after_revoke_B"]["B"]["state"] == "Revoked"
        and fixed_observed["audit_count"] == 0
    )

    frozen_detail = {"checked": False, "reason": "preserved frozen source absent"}
    frozen = LANE / "provenance" / "frozen" / "pipe_model.py"
    if frozen.is_file():
        spec = importlib.util.spec_from_file_location("frozen_pipe_model_repro", frozen)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        frozen_observed, frozen_err = run_case(module.Pipe)
        frozen_matches_current = (
            frozen_observed["after_close_A"] == expected_current["after_close_A"]
            and frozen_observed["after_revoke_B"]["revoke_result"] == "NotAuthorized"
            and frozen_observed["after_revoke_B"]["B"]["state"] == "Live"
        )
        frozen_detail = {
            "checked": True,
            "source": "provenance/frozen/pipe_model.py",
            "sha256": sha_path(frozen),
            "matches_expected_current": frozen_matches_current,
            "fails_intended": frozen_err == "NotAuthorized",
            "observed": frozen_observed,
        }

    pre_fix = EVIDENCE / "reproduction-pre-fix.txt"
    pre_fix_detail = None
    if pre_fix.is_file():
        pre_fix_detail = {
            "path": "evidence/reproduction-pre-fix.txt",
            "sha256": sha_path(pre_fix),
            "retained": True,
        }

    ok = (
        legacy_matches_current
        and legacy_fails_intended
        and fixed_matches_intended
        and (not frozen_detail["checked"]
             or (frozen_detail["matches_expected_current"] and frozen_detail["fails_intended"]))
    )
    payload = {
        "schema": 1,
        "scope": "host-model/static defect reproduction over local frozen model/fixture; not independent runtime reproduction, Blood/native/QEMU evidence",
        "fixture_reconciliation": {
            "input_rights_conflict": "fixture A Manage-only cannot grant B Read under attenuation; executable case grants A Manage+Receive",
            "source_fixture": "fixture/ (pinned frozen lineage fixture copy)",
        },
        "legacy_close_detach": {
            "origin": "pre-fix close-detach fault fixture; actual defect shape",
            "status": "FAIL (intended semantics retained)",
            "fails_intended": legacy_fails_intended,
            "matches_expected_current": legacy_matches_current,
            "observed": legacy_observed,
            "error": legacy_err,
        },
        "fixed_model": {
            "status": "PASS" if fixed_matches_intended else "FAIL",
            "matches_expected_intended": fixed_matches_intended,
            "observed": fixed_observed,
            "error": fixed_err,
        },
        "frozen_actual": frozen_detail,
        "retained_pre_fix_evidence": pre_fix_detail,
        "ok": ok,
    }
    lines = [
        f"legacy close-detach: {'FAIL (expected defect)' if legacy_fails_intended else 'UNEXPECTED PASS'} "
        f"matches_expected_current={legacy_matches_current}",
        f"  observed={json.dumps(legacy_observed, sort_keys=True)}",
        f"fixed model: {'PASS' if fixed_matches_intended else 'FAIL'} "
        f"observed={json.dumps(fixed_observed, sort_keys=True)}",
        f"frozen actual: {json.dumps(frozen_detail, sort_keys=True)}",
        f"retained pre-fix evidence: {json.dumps(pre_fix_detail, sort_keys=True)}",
        f"reproduction: {'PASS' if ok else 'FAIL'}",
    ]
    text = "\n".join(lines) + "\n"
    (EVIDENCE / "reproduction.txt").write_text(text, encoding="utf-8")
    (EVIDENCE / "reproduction.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
