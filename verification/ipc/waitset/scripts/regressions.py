#!/usr/bin/env python3
"""Minimal regression checks for waitset token/wake/key invariants.

Modes select the modeled source: baseline (frozen team-waitset), review-patch
(frozen review fix), or corrected (team-waitset-fix). Each regression asserts
the invariant directly, so baseline/review-patch failures are preserved as
evidence rather than being hidden behind an oracle equality check.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import fix_models as fm  # noqa: E402
import waitset_models as rm  # noqa: E402
import blood_model as bm  # noqa: E402


def call(fn):
    try:
        return ("ok", fn())
    except (bm.ModelError, rm.AdapterError) as exc:
        return ("err", exc.kind)


def blocked_setup(model_cls, max_tasks=2):
    sched = rm.RealSchedulerModel(rm.sched_cfg(max_tasks), fm.SC)
    realm = bm.IpcModel(rm.realm_cfg(4), fm.IC)
    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = rm.actor_of(a), rm.actor_of(b)
    assert rm.pick_one(sched) == a
    e1 = realm.create_endpoint(actor_a, 1)
    wall = model_cls.new(a, actor_a, 150, 1)
    wall.add(sched, e1[1], "Receive")
    assert wall.arm(sched, realm) == ("Blocked", None)
    return sched, realm, a, b, actor_a, actor_b, e1, wall


def reg_stale_notify(model_cls):
    sched, realm, a, b, actor_a, actor_b, e1, w = blocked_setup(model_cls)
    assert rm.pick_one(sched) == b
    assert sched.wake_one(150) == a  # external wake; key reused by b below
    # Re-create a minimal stale-key scenario with key 150 reused by task b.
    e2 = realm.create_endpoint(actor_b, 1)
    w2 = model_cls.new(b, actor_b, 150, 1)
    w2.add(sched, e2[1], "Receive")
    assert w2.arm(sched, realm) == ("Blocked", None)
    assert sched.state_of(b) == ("Blocked", 150)
    realm.send(actor_a, e1[1], (0x11,), 1)
    out = call(lambda: w.notify(sched, realm))
    assert out[0] == "err", out
    assert w.state == "Idle", ("stale waitset must reset Idle", w.state)
    assert w.live_token_count() == 0, w.live_token_count()
    assert realm.counts()["waiters"] == 1, realm.counts()["waiters"]
    assert sched.state_of(b) == ("Blocked", 150), sched.state_of(b)
    assert sched.waiter_count(150) == 1, sched.waiter_count(150)


def reg_failed_notify_wake(model_cls):
    sched, realm, a, b, actor_a, actor_b, e1, w = blocked_setup(model_cls)
    assert rm.pick_one(sched) == b
    send = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    realm.send(actor_b, send, (0x11,), 1)
    saved = sched.next_order
    sched.next_order = bm.U64_MAX
    out = call(lambda: w.notify(sched, realm))
    assert out == ("err", "CounterOverflow"), out
    assert realm.counts()["waiters"] == 0, realm.counts()["waiters"]
    assert w.live_token_count() == 0, w.live_token_count()
    assert w.state == "Blocked", ("failed wake must retain blocked obligation", w.state)
    assert sched.state_of(a) == ("Blocked", 150), sched.state_of(a)
    assert sched.waiter_count(150) == 1, sched.waiter_count(150)
    ent = w.entry(0)
    assert ent is not None and ent["cancelled"], ent
    sched.next_order = saved
    rep = call(lambda: w.cancel(sched, realm))
    assert rep[0] == "ok" and rep[1]["woke"] is True, rep
    assert w.state == "Idle", w.state
    assert sched.state_of(a) != ("Blocked", 150), sched.state_of(a)
    assert sched.waiter_count(150) == 0 and realm.counts()["waiters"] == 0


def reg_failed_cancel_wake(model_cls):
    sched, realm, a, b, actor_a, actor_b, e1, w = blocked_setup(model_cls)
    assert rm.pick_one(sched) == b
    saved = sched.next_order
    sched.next_order = bm.U64_MAX
    out = call(lambda: w.cancel(sched, realm))
    assert out == ("err", "CounterOverflow"), out
    assert realm.counts()["waiters"] == 0, realm.counts()["waiters"]
    assert w.live_token_count() == 0, w.live_token_count()
    assert w.state == "Blocked", ("failed cancel wake must retain obligation", w.state)
    assert sched.state_of(a) == ("Blocked", 150), sched.state_of(a)
    assert sched.waiter_count(150) == 1
    ent = w.entry(0)
    assert ent is not None and ent["cancelled"], ent
    sched.next_order = saved
    rep = call(lambda: w.cancel(sched, realm))
    assert rep[0] == "ok" and rep[1]["woke"] is True, rep
    assert w.state == "Idle" and sched.waiter_count(150) == 0
    assert sched.state_of(a) != ("Blocked", 150), sched.state_of(a)


def reg_key_collision(model_cls):
    sched, realm, a, b, actor_a, actor_b, e1, w = blocked_setup(model_cls)
    assert rm.pick_one(sched) == b
    e2 = realm.create_endpoint(actor_b, 1)
    w2 = model_cls.new(b, actor_b, 150, 1)
    w2.add(sched, e2[1], "Receive")
    out = call(lambda: w2.arm(sched, realm))
    assert out == ("err", "WrongOwner"), out
    assert w2.state == "Idle" and w2.live_token_count() == 0
    assert realm.counts()["waiters"] == 1, realm.counts()["waiters"]
    assert sched.waiter_count(150) == 1 and sched.state_of(b) == "Running"
    assert sched.state_of(a) == ("Blocked", 150)


def reg_armed_reinit(model_cls):
    sched = rm.RealSchedulerModel(rm.sched_cfg(1), fm.SC)
    realm = bm.IpcModel(rm.realm_cfg(2), fm.IC)
    a = sched.spawn(0)
    actor_a = rm.actor_of(a)
    assert rm.pick_one(sched) == a
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 161, 1)
    w.add(sched, e1[1], "Receive")
    assert w.arm(sched, realm) == ("Blocked", None)
    out = call(lambda: w.init(a, actor_a, 162, 1))
    assert out == ("err", "Busy"), out
    assert w.state == "Blocked", w.state
    assert w.wait_key == 161 and w.live_token_count() == 1
    assert realm.counts()["waiters"] == 1, realm.counts()["waiters"]
    assert sched.waiter_count(161) == 1 and sched.state_of(a) == ("Blocked", 161)
    rep = call(lambda: w.cancel(sched, realm))
    assert rep[0] == "ok" and rep[1]["woke"] is True, rep
    assert w.state == "Idle" and realm.counts()["waiters"] == 0
    assert sched.waiter_count(161) == 0


REGRESSIONS = [
    ("stale_notify_after_external_wake_key_reuse", reg_stale_notify),
    ("failed_notify_wake_no_leak_retains_wake", reg_failed_notify_wake),
    ("failed_cancel_wake_no_leak_retains_wake", reg_failed_cancel_wake),
    ("duplicate_wait_key_rejected_at_arm", reg_key_collision),
    ("armed_reinit_busy_no_token_leak", reg_armed_reinit),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", choices=sorted(fm.MODELS), required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    model_cls = fm.MODELS[args.model]
    lines = [f"model: {args.model}"]
    failures = 0
    for name, fn in REGRESSIONS:
        try:
            fn(model_cls)
            lines.append(f"PASS {name}")
        except Exception as exc:  # preserve failure classification in evidence
            failures += 1
            lines.append(f"FAIL {name}: {type(exc).__name__}: {exc}")
    lines.append(f"result: {'PASS' if failures == 0 else 'FAIL'} failures={failures}")
    text = "\n".join(lines) + "\n"
    if args.out:
        out = Path(args.out)
        lane = HERE.parent.resolve()
        if not out.resolve(strict=False).is_relative_to(lane):
            raise SystemExit("refusing output outside lane")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
