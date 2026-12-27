#!/usr/bin/env python3
"""Independent semantics checks for the close-lineage pipe fix.

Checks frozen fixture expected-current/expected-intended semantics, reconciles
the fixture's non-attenuated rights input, differential-tests the fixed model
against a clean-room oracle (including deterministic fuzz), and exercises
tombstone exhaustion/reclaim plus generation exhaustion. Host-model/static
only; no Blood compiler or native execution.
"""
from __future__ import annotations

import importlib.util
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
EVIDENCE = LANE / "evidence"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402
from semantics_oracle import LineageOracle, OracleError  # noqa: E402

CHECKS: list[tuple[bool, str, dict]] = []


def record(ok: bool, name: str, detail: dict | None = None):
    CHECKS.append((ok, name, detail or {}))
    if not ok:
        raise AssertionError(f"{name}: {detail}")


def rights_tuple(r: pm.Rights) -> tuple[bool, bool, bool]:
    return (r.send, r.receive, r.manage)


def model_semantic(p) -> dict:
    handles = {}
    for i, rec in enumerate(p.handles):
        if rec.state == "Free":
            continue
        handles[f"{i + 1}:{rec.generation}"] = {
            "state": rec.state,
            "closed": rec.closed,
            "parent": list(rec.parent) if rec.parent is not None else None,
            "rights": [rec.rights.send, rec.rights.receive, rec.rights.manage],
        }
    return {
        "handle_count": p.handle_count,
        "audit": p.audit(),
        "handles": handles,
    }


def outcome(fn):
    try:
        return ("ok", fn())
    except (pm.PipeError, OracleError) as err:
        return ("err", err.kind)
    except Exception as err:  # frozen fixture model has its own PipeError class
        kind = getattr(err, "kind", None)
        if kind is None:
            raise
        return ("err", kind)


def fixture_case(model_cls, fixture_tasks=(1, 2, 3)):
    root_task, alice, bob = fixture_tasks
    p, root = model_cls.new(root_task, 16)
    a = p.grant(root_task, root, alice, pm.Rights(receive=True, manage=True))
    b = p.grant(alice, a, bob, pm.Rights.receive_only())
    p.close(alice, a)
    after_close = {
        "A": {
            "state": p.handles[a[0] - 1].state,
            "parent_slot": p.handles[a[0] - 1].parent,
        },
        "B": {
            "state": p.handles[b[0] - 1].state,
            "parent_slot": p.handles[b[0] - 1].parent,
        },
    }
    revoke = outcome(lambda: p.revoke(root_task, b))
    after_revoke_b = {
        "revoke_result": "Ok" if revoke[0] == "ok" else revoke[1],
        "revoke_revoked_count": revoke[1] if revoke[0] == "ok" else 0,
        "B": {"state": p.handles[b[0] - 1].state},
        "audit_count": p.audit()["count"],
    }
    return {
        "root": root,
        "A": a,
        "B": b,
        "after_close_A": {
            "A": {"state": after_close["A"]["state"],
                  "parent": "root" if after_close["A"]["parent_slot"] == root else
                  after_close["A"]["parent_slot"]},
            "B": {"state": after_close["B"]["state"],
                  "parent": ("A" if after_close["B"]["parent_slot"] == a else
                             after_close["B"]["parent_slot"])},
        },
        "after_revoke_B": after_revoke_b,
    }


def oracle_fixture_case():
    root_task, alice, bob = 1, 2, 3
    o = LineageOracle(root_task, 16)
    root = o.root
    a = o.grant(root_task, root, alice, (False, True, True))
    b = o.grant(alice, a, bob, (False, True, False))
    o.close(alice, a)
    close_state = {
        "A": {"state": o.slots[a[0] - 1]["state"],
              "parent": "root" if o.slots[a[0] - 1]["parent"] == root else "A"},
        "B": {"state": o.slots[b[0] - 1]["state"],
              "parent": "A" if o.slots[b[0] - 1]["parent"] == a else None},
    }
    revoke = outcome(lambda: o.revoke(root_task, b))
    return {
        "after_close_A": close_state,
        "after_revoke_B": {
            "revoke_result": "Ok" if revoke[0] == "ok" else revoke[1],
            "revoke_revoked_count": revoke[1] if revoke[0] == "ok" else 0,
            "B": {"state": o.slots[b[0] - 1]["state"]},
        },
        "audit": o.audit(),
    }


def check_fixture():
    fixture = LANE / "fixture"
    expected_current = json.loads((fixture / "expected-current.json").read_text(encoding="utf-8"))
    expected_intended = json.loads((fixture / "expected-intended.json").read_text(encoding="utf-8"))
    input_data = json.loads((fixture / "input.json").read_text(encoding="utf-8"))

    # Reconcile the frozen fixture's rights: A has Manage only while B has Read.
    p, root = pm.CorrectedPipe.new(1, 16)
    a = p.grant(1, root, 2, pm.Rights(manage=True))
    conflict = outcome(lambda: p.grant(2, a, 3, pm.Rights.receive_only()))
    record(conflict == ("err", "RightsEscalation"),
           "fixture_rights_copy_is_not_attenuable",
           {"input_rights": input_data["initial_handles"],
            "outcome": conflict,
            "reconciliation": "executable construction grants A Manage+Receive; B Receive-only is subset"})

    current = fixture_case(pm.CloseDetachPipe)
    for key in ("A", "B"):
        record(current["after_close_A"][key] == expected_current["after_close_A"][key],
               f"expected_current_after_close_{key}", current)
    record(current["after_revoke_B"]["revoke_result"] ==
           expected_current["after_revoke_B"]["revoke_result"] and
           current["after_revoke_B"]["revoke_revoked_count"] == 0 and
           current["after_revoke_B"]["B"]["state"] == "Live",
           "expected_current_root_revoke_detached_fails", current["after_revoke_B"])
    record(current["after_revoke_B"]["audit_count"] == 0,
           "expected_current_audit_clean", current["after_revoke_B"])

    intended = fixture_case(pm.CorrectedPipe)
    for key in ("A", "B"):
        record(intended["after_close_A"][key] == expected_intended["after_close_A"][key],
               f"expected_intended_after_close_{key}", intended)
    record(intended["after_revoke_B"]["revoke_result"] == "Ok" and
           intended["after_revoke_B"]["revoke_revoked_count"] == 1 and
           intended["after_revoke_B"]["B"]["state"] == "Revoked",
           "expected_intended_root_revoke_child", intended["after_revoke_B"])
    record(intended["after_revoke_B"]["audit_count"] == 0,
           "expected_intended_audit_clean", intended["after_revoke_B"])

    oracle_intended = oracle_fixture_case()
    record(oracle_intended["after_close_A"] == intended["after_close_A"] and
           oracle_intended["after_revoke_B"]["revoke_result"] == "Ok" and
           oracle_intended["after_revoke_B"]["revoke_revoked_count"] == 1 and
           oracle_intended["after_revoke_B"]["B"]["state"] == "Revoked" and
           oracle_intended["audit"]["count"] == 0,
           "independent_oracle_matches_intended_fixture", oracle_intended)

    frozen = LANE / "provenance" / "frozen" / "pipe_model.py"
    frozen_detail = {"checked": False, "reason": "preserved frozen source absent"}
    if frozen.is_file():
        spec = importlib.util.spec_from_file_location("frozen_pipe_model_resume", frozen)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        frozen_case = fixture_case(module.Pipe)
        record(frozen_case["after_close_A"] == expected_current["after_close_A"] and
               frozen_case["after_revoke_B"]["revoke_result"] == "NotAuthorized" and
               frozen_case["after_revoke_B"]["B"]["state"] == "Live",
               "frozen_actual_model_matches_expected_current", frozen_case)
        frozen_detail = {"checked": True,
                         "model": "provenance/frozen/pipe_model.py",
                         "result": frozen_case["after_revoke_B"]}
    record(True, "fixture_loaded", {"fixture": [f.name for f in sorted(fixture.iterdir())],
                                    "frozen_actual": frozen_detail})


def check_exhaustion_reuse():
    p, root = pm.CorrectedPipe.new(1, 16)
    o = LineageOracle(1, 16)
    ops = []
    def both(fn_m, fn_o):
        rm = outcome(fn_m)
        ro = outcome(fn_o)
        record(rm == ro, "exhaustion_step_outcome", {"model": rm, "oracle": ro, "ops": list(ops)})
        ops.append({"model": rm, "oracle": ro})
        return rm, ro

    parent = pm.Rights(receive=True, manage=True)
    parent_t = rights_tuple(parent)
    rm, ro = both(lambda: p.grant(1, root, 2, parent),
                  lambda: o.grant(1, o.root, 2, parent_t))
    assert rm[0] == "ok" and ro[0] == "ok" and rm[1] == ro[1]
    parent_h = rm[1]
    child_t = (False, True, False)
    rm, ro = both(lambda: p.grant(2, parent_h, 3, pm.Rights.receive_only()),
                  lambda: o.grant(2, parent_h, 3, child_t))
    assert rm[0] == "ok" and rm[1] == ro[1]
    child_h = rm[1]
    both(lambda: p.close(2, parent_h), lambda: o.close(2, parent_h))
    record(model_semantic(p) == o.semantic_snapshot(),
           "tombstone_model_matches_oracle", {"model": model_semantic(p)})
    send_only = pm.Rights.send_only()
    send_t = (True, False, False)
    for _ in range(2, pm.MAX_HANDLES - 1):
        rm, _ = both(lambda: p.grant(1, root, 2, send_only),
                     lambda: o.grant(1, o.root, 2, send_t))
        assert rm[0] == "ok"
    before = model_semantic(p)
    rm, _ = both(lambda: p.grant(1, root, 2, send_only),
                 lambda: o.grant(1, o.root, 2, send_t))
    record(rm == ("err", "HandleLimit"), "closed_tombstone_exhaustion_handle_limit", rm)
    record(model_semantic(p) == before, "exhaustion_failure_is_pre_mutation", {})
    both(lambda: p.close(3, child_h), lambda: o.close(3, child_h))
    rm, _ = both(lambda: p.grant(1, root, 2, send_only),
                 lambda: o.grant(1, o.root, 2, send_t))
    record(rm[0] == "ok" and rm[1][0] == parent_h[0] and rm[1][1] == parent_h[1] + 1,
           "closed_tombstone_slot_reclaimed_with_new_generation", rm)
    reused = rm[1]
    record(outcome(lambda: p.write(2, parent_h, b"x")) == ("err", "StaleHandle") and
           outcome(lambda: o.close(2, parent_h)) == ("err", "StaleHandle"),
           "old_closed_handle_stale_after_reuse", {})
    record(outcome(lambda: p.read(3, child_h, 1)) == ("err", "RevokedHandle") and
           outcome(lambda: o.revoke(3, child_h)) == ("err", "RevokedHandle"),
           "old_child_handle_revoked", {})
    record(outcome(lambda: p.write(2, reused, b"x")) == ("ok", 1),
           "reused_handle_operable", {})
    rm, ro = both(lambda: p.revoke(1, root), lambda: o.revoke(1, o.root))
    record(rm == ro and rm == ("ok", pm.MAX_HANDLES - 1),
           "root_revoke_cascades_after_reclaim", rm)
    record(model_semantic(p) == o.semantic_snapshot() and
           p.audit()["count"] == 0 and o.audit()["count"] == 0,
           "exhaustion_reuse_final_state_matches_oracle", model_semantic(p))


def check_generation_exhaustion():
    p, root = pm.CorrectedPipe.new(1, 16)
    o = LineageOracle(1, 16)
    h = p.grant(1, root, 2, pm.Rights.send_only())
    oh = o.grant(1, o.root, 2, (True, False, False))
    p.close(2, h)
    o.close(2, oh)
    slot = h[0] - 1
    p.handles[slot].generation = pm.U64_MAX
    o.slots[slot]["gen"] = pm.U64_MAX
    before = model_semantic(p)
    before_o = o.semantic_snapshot()
    rm = outcome(lambda: p.grant(1, root, 2, pm.Rights.send_only()))
    ro = outcome(lambda: o.grant(1, o.root, 2, (True, False, False)))
    record(rm == ro == ("err", "GenerationExhausted"),
           "generation_exhaustion_fails_closed", {"model": rm, "oracle": ro})
    record(model_semantic(p) == before and o.semantic_snapshot() == before_o,
           "generation_exhaustion_is_pre_mutation", {})
    record(p.audit()["count"] == 0 and o.audit()["count"] == 0,
           "generation_exhaustion_audit_clean", {})


RIGHT_COMBOS = [
    (True, False, False), (False, True, False), (False, False, True),
    (True, True, False), (True, False, True), (False, True, True),
    (True, True, True),
]


def check_fuzz_oracle():
    rng = random.Random(20261227)
    trials = 12
    steps = 60
    operations = 0
    for trial in range(trials):
        p, root = pm.CorrectedPipe.new(1, 16)
        o = LineageOracle(1, 16)
        all_handles = [root]
        for step in range(steps):
            live = [o.root]
            for i, rec in enumerate(o.slots):
                if rec["state"] == "Live":
                    h = (i + 1, rec["gen"])
                    if h not in live:
                        live.append(h)
            choice = rng.randrange(100)
            if choice < 45:
                parent = rng.choice(live if rng.randrange(100) < 80 else all_handles)
                actor = rng.randrange(1, 5)
                if rng.randrange(100) < 65:
                    pidx = o._any(parent)
                    if pidx is not None:
                        actor = o.slots[pidx]["holder"]
                holder = rng.randrange(2, 5)
                rights = rng.choice(RIGHT_COMBOS)
                mr = pm.Rights(send=rights[0], receive=rights[1], manage=rights[2])
                rm = outcome(lambda: p.grant(actor, parent, holder, mr))
                ro = outcome(lambda: o.grant(actor, parent, holder, rights))
            elif choice < 68:
                handle = rng.choice(all_handles)
                actor = rng.randrange(1, 5)
                rm = outcome(lambda: p.close(actor, handle))
                ro = outcome(lambda: o.close(actor, handle))
            elif choice < 94:
                handle = rng.choice(all_handles)
                actor = rng.randrange(1, 5)
                if rng.randrange(100) < 55:
                    idx = o._any(handle)
                    if idx is not None:
                        actor = o.slots[idx]["holder"]
                rm = outcome(lambda: p.revoke(actor, handle))
                ro = outcome(lambda: o.revoke(actor, handle))
            else:
                stale = (rng.randrange(1, pm.MAX_HANDLES + 2), rng.randrange(1, 5))
                actor = rng.randrange(1, 5)
                rm = outcome(lambda: p.close(actor, stale))
                ro = outcome(lambda: o.close(actor, stale))
            if rm != ro:
                record(False, "fuzz_outcome_matches_oracle",
                       {"trial": trial, "step": step, "model": rm, "oracle": ro})
            if rm[0] == "ok" and choice < 45:
                all_handles.append(rm[1])
            model_state = model_semantic(p)
            oracle_state = o.semantic_snapshot()
            if model_state != oracle_state:
                record(False, "fuzz_state_matches_oracle",
                       {"trial": trial, "step": step, "model": model_state,
                        "oracle": oracle_state})
            if p.audit()["count"] != 0 or o.audit()["count"] != 0:
                record(False, "fuzz_audit_clean",
                       {"trial": trial, "step": step, "model": p.audit(),
                        "oracle": o.audit()})
            operations += 1
    record(True, "fuzz_oracle_differential_summary",
           {"trials": trials, "steps_per_trial": steps,
            "operations": operations,
            "outcome_state_audit_checks_per_operation": 3})


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    try:
        check_fixture()
        check_exhaustion_reuse()
        check_generation_exhaustion()
        check_fuzz_oracle()
    except AssertionError as err:
        ok = False
        failure = str(err)
    else:
        ok = True
        failure = None
    lines = [f"{'PASS' if passed else 'FAIL'} {name} {json.dumps(detail, sort_keys=True)}"
             for passed, name, detail in CHECKS]
    if failure is not None:
        lines.append(f"FAILED: {failure}")
    lines.append(f"independent-check: {'PASS' if ok else 'FAIL'} checks={len(CHECKS)}")
    (EVIDENCE / "independent_check.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (EVIDENCE / "independent_check.json").write_text(json.dumps({
        "schema": 1,
        "scope": "host-model/static oracle/differential semantics checks; not independent runtime reproduction, Blood/native/QEMU evidence",
        "ok": ok,
        "failure": failure,
        "checks": [{"ok": p, "name": n, "detail": d} for p, n, d in CHECKS],
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("\n".join(lines[-1:] + ([f"FAILED: {failure}"] if failure else [])))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
