#!/usr/bin/env python3
"""Deterministic interleaving tests for the team-waitset review.

Each scenario runs the same serialized operation script against:
- ActualWaitset: mechanical model of current team-waitset/waitset.blood
- OracleWaitset: independent specification oracle
- FixedWaitset: model of the isolated fix in fixes/waitset.blood

Normal scenarios require actual == oracle == fixed.  Bug scenarios require
actual != oracle and fixed == oracle, and assert the concrete stale-wakeup or
leaked-registration poststate difference.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
LANE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LANE / "scripts"))
import waitset_models as wm  # noqa: E402
import blood_model as bm  # noqa: E402

SC, IC = wm.parse_constants()


def call(fn):
    try:
        return ("ok", fn())
    except (bm.ModelError, wm.AdapterError) as exc:
        return ("err", exc.kind)


def yield_if_running(sched):
    if sched.current is not None:
        return sched.yield_current()
    return None


def pick_specific(sched, target):
    for _ in range(8):
        tid = wm.pick_one(sched)
        if tid == target:
            return tid
        sched.yield_current()
    raise AssertionError(f"target {target} not picked")


def scenario_simultaneous_readiness(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    e2 = realm.create_endpoint(actor_a, 1)
    e3 = realm.create_endpoint(actor_a, 1)
    send1 = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    send2 = realm.grant(actor_a, e2[1], actor_b, {"Send"})
    send3 = realm.grant(actor_a, e3[1], actor_b, {"Send"})
    w = model_cls.new(a, actor_a, 70, 3)
    w.add(sched, e1[1], "Receive")
    w.add(sched, e2[1], "Receive")
    w.add(sched, e3[1], "Receive")
    realm.send(actor_b, send3, (0x33,), 1)
    outcomes.append(("arm_ready2", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("recv3", call(lambda: realm.receive(actor_a, e3[1]))))
    realm.send(actor_b, send1, (0x11,), 1)
    realm.send(actor_b, send2, (0x22,), 1)
    outcomes.append(("arm_ready0", call(lambda: w.arm(sched, realm))))
    snap(w)
    w.clear(sched)
    w.add(sched, e2[1], "Receive")
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm_reordered", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("recv2", call(lambda: realm.receive(actor_a, e2[1]))))
    outcomes.append(("recv1", call(lambda: realm.receive(actor_a, e1[1]))))
    w.clear(sched)
    w.add(sched, e1[1], "Receive")
    w.add(sched, e2[1], "Receive")
    w.add(sched, e3[1], "Receive")
    outcomes.append(("arm_blocked", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    realm.send(actor_b, send2, (0x22,), 1)
    outcomes.append(("notify_1", call(lambda: w.notify(sched, realm))))
    snap(w)
    realm.send(actor_b, send1, (0x11,), 1)
    outcomes.append(("yield_b", sched.yield_current()))
    outcomes.append(("pick_a", wm.pick_one(sched)))
    outcomes.append(("resolve_0", call(lambda: w.resolve(sched, realm))))
    snap(w)
    outcomes.append(("recv1b", call(lambda: realm.receive(actor_a, e1[1]))))
    outcomes.append(("recv2b", call(lambda: realm.receive(actor_a, e2[1]))))
    recv_b = realm.grant(actor_a, e1[1], actor_b, {"Receive"})
    outcomes.append(("arm_retry", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b2", wm.pick_one(sched)))
    realm.send(actor_b, send1, (0x44,), 1)
    outcomes.append(("notify_retry", call(lambda: w.notify(sched, realm))))
    snap(w)
    outcomes.append(("recv_b", call(lambda: realm.receive(actor_b, recv_b))))
    outcomes.append(("yield_b2", sched.yield_current()))
    outcomes.append(("pick_a2", wm.pick_one(sched)))
    outcomes.append(("resolve_retry", call(lambda: w.resolve(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_cancellation_races(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    e2 = realm.create_endpoint(actor_a, 1)
    send1 = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    w = model_cls.new(a, actor_a, 88, 2)
    w.add(sched, e1[1], "Receive")
    w.add(sched, e2[1], "Receive")
    outcomes.append(("arm1", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    outcomes.append(("cancel_blocked", call(lambda: w.cancel(sched, realm))))
    snap(w)
    outcomes.append(("yield_b", sched.yield_current()))
    outcomes.append(("pick_a", wm.pick_one(sched)))
    outcomes.append(("arm2", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b2", wm.pick_one(sched)))
    realm.send(actor_b, send1, (0x11,), 1)
    outcomes.append(("notify", call(lambda: w.notify(sched, realm))))
    snap(w)
    outcomes.append(("cancel_woken", call(lambda: w.cancel(sched, realm))))
    snap(w)
    outcomes.append(("cancel_idle", call(lambda: w.cancel(sched, realm))))
    snap(w)
    outcomes.append(("yield_b2", sched.yield_current()))
    outcomes.append(("pick_a2", wm.pick_one(sched)))
    outcomes.append(("recv1", call(lambda: realm.receive(actor_a, e1[1]))))
    outcomes.append(("arm3", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b3", wm.pick_one(sched)))
    outcomes.append(("cancel_a", call(lambda: sched.cancel(a))))
    snap(w)
    outcomes.append(("notify_stale", call(lambda: w.notify(sched, realm))))
    snap(w)
    d = sched.spawn(0)
    actor_d = wm.actor_of(d)
    outcomes.append(("spawn_d", d))
    outcomes.append(("yield_b3", sched.yield_current()))
    outcomes.append(("pick_d", wm.pick_one(sched)))
    e3 = realm.create_endpoint(actor_d, 1)
    w2 = model_cls.new(d, actor_d, 66, 1)
    w2.add(sched, e3[1], "Receive")
    outcomes.append(("arm_w2", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    outcomes.append(("old_notify", call(lambda: w.notify(sched, realm))))
    outcomes.append(("old_cancel", call(lambda: w.cancel(sched, realm))))
    snap(w2)
    outcomes.append(("cancel_w2", call(lambda: w2.cancel(sched, realm))))
    snap(w2)
    return outcomes, snaps


def scenario_revoked_capabilities(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(3), SC)
    realm = bm.IpcModel(wm.realm_cfg(6, max_endpoints=16), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    b = sched.spawn(0)
    a = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_b, 1)
    e2 = realm.create_endpoint(actor_b, 1)
    e3 = realm.create_endpoint(actor_b, 1)
    recv1 = realm.grant(actor_b, e1[1], actor_a, {"Receive"})
    recv2 = realm.grant(actor_b, e2[1], actor_a, {"Receive"})
    recv3 = realm.grant(actor_b, e3[1], actor_a, {"Receive"})
    outcomes.append(("yield_b", sched.yield_current()))
    outcomes.append(("pick_a", wm.pick_one(sched)))
    w = model_cls.new(a, actor_a, 99, 3)
    w.add(sched, recv1, "Receive")
    w.add(sched, recv2, "Receive")
    w.add(sched, recv3, "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b2", wm.pick_one(sched)))
    outcomes.append(("revoke1", call(lambda: realm.revoke(actor_b, recv1))))
    outcomes.append(("notify_cancel", call(lambda: w.notify(sched, realm))))
    snap(w)
    outcomes.append(("yield_b2", sched.yield_current()))
    outcomes.append(("pick_a2", wm.pick_one(sched)))
    outcomes.append(("resolve_cancel", call(lambda: w.resolve(sched, realm))))
    snap(w)
    outcomes.append(("recv1_revoked", call(lambda: realm.receive(actor_a, recv1))))
    outcomes.append(("exit_a", sched.exit_current()))
    d = sched.spawn(0)
    actor_d = wm.actor_of(d)
    outcomes.append(("pick_b3", wm.pick_one(sched)))
    e4 = realm.create_endpoint(actor_b, 1)
    e5 = realm.create_endpoint(actor_b, 1)
    recv4 = realm.grant(actor_b, e4[1], actor_d, {"Receive"})
    recv5 = realm.grant(actor_b, e5[1], actor_d, {"Receive"})
    outcomes.append(("yield_b3", sched.yield_current()))
    outcomes.append(("pick_d", wm.pick_one(sched)))
    w2 = model_cls.new(d, actor_d, 101, 2)
    w2.add(sched, recv4, "Receive")
    w2.add(sched, recv5, "Receive")
    outcomes.append(("arm2", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    outcomes.append(("pick_b4", wm.pick_one(sched)))
    realm.send(actor_b, e5[1], (0x77,), 1)
    outcomes.append(("revoke4", call(lambda: realm.revoke(actor_b, recv4))))
    outcomes.append(("notify_ready", call(lambda: w2.notify(sched, realm))))
    snap(w2)
    outcomes.append(("yield_b4", sched.yield_current()))
    outcomes.append(("pick_d2", wm.pick_one(sched)))
    outcomes.append(("resolve_winner", call(lambda: w2.resolve(sched, realm))))
    snap(w2)
    outcomes.append(("recv5", call(lambda: realm.receive(actor_d, recv5))))
    e6 = realm.create_endpoint(actor_d, 1)
    e7 = realm.create_endpoint(actor_d, 1)
    recv6 = realm.grant(actor_d, e6[1], actor_d, {"Receive"})
    recv7 = realm.grant(actor_d, e7[1], actor_d, {"Receive"})
    send6 = realm.grant(actor_d, e6[1], actor_b, {"Send"})
    w3 = model_cls.new(d, actor_d, 102, 2)
    w3.add(sched, recv6, "Receive")
    w3.add(sched, recv7, "Receive")
    outcomes.append(("arm3", call(lambda: w3.arm(sched, realm))))
    snap(w3)
    outcomes.append(("pick_b5", wm.pick_one(sched)))
    realm.send(actor_b, send6, (0x66,), 1)
    outcomes.append(("notify3", call(lambda: w3.notify(sched, realm))))
    snap(w3)
    outcomes.append(("revoke6", call(lambda: realm.revoke(actor_d, recv6))))
    outcomes.append(("yield_b5", sched.yield_current()))
    outcomes.append(("pick_d3", wm.pick_one(sched)))
    outcomes.append(("resolve3", call(lambda: w3.resolve(sched, realm))))
    snap(w3)
    outcomes.append(("recv6_revoked", call(lambda: realm.receive(actor_d, recv6))))
    outcomes.append(("close_e6", call(lambda: realm.close_endpoint(actor_d, e6[1]))))
    e8 = realm.create_endpoint(actor_d, 1)
    e9 = realm.create_endpoint(actor_d, 1)
    recv8 = realm.grant(actor_d, e8[1], actor_d, {"Receive"})
    recv9 = realm.grant(actor_d, e9[1], actor_d, {"Receive"})
    w4 = model_cls.new(d, actor_d, 103, 2)
    w4.add(sched, recv8, "Receive")
    w4.add(sched, recv9, "Receive")
    outcomes.append(("arm4", call(lambda: w4.arm(sched, realm))))
    snap(w4)
    outcomes.append(("pick_b6", wm.pick_one(sched)))
    outcomes.append(("revoke8", call(lambda: realm.revoke(actor_d, recv8))))
    outcomes.append(("revoke9", call(lambda: realm.revoke(actor_d, recv9))))
    outcomes.append(("notify4", call(lambda: w4.notify(sched, realm))))
    snap(w4)
    outcomes.append(("yield_b6", sched.yield_current()))
    outcomes.append(("pick_d4", wm.pick_one(sched)))
    outcomes.append(("resolve4", call(lambda: w4.resolve(sched, realm))))
    snap(w4)
    e10 = realm.create_endpoint(actor_d, 1)
    e11 = realm.create_endpoint(actor_d, 1)
    recv10 = realm.grant(actor_d, e10[1], actor_d, {"Receive"})
    recv11 = realm.grant(actor_d, e11[1], actor_d, {"Receive"})
    outcomes.append(("revoke11", call(lambda: realm.revoke(actor_d, recv11))))
    w5 = model_cls.new(d, actor_d, 104, 2)
    w5.add(sched, recv10, "Receive")
    w5.add(sched, recv11, "Receive")
    outcomes.append(("arm5_fail", call(lambda: w5.arm(sched, realm))))
    snap(w5)
    e12 = realm.create_endpoint(actor_d, 1)
    recv12 = realm.grant(actor_d, e12[1], actor_d, {"Receive"})
    w5.clear(sched)
    w5.add(sched, recv10, "Receive")
    w5.add(sched, recv12, "Receive")
    outcomes.append(("arm5_retry", call(lambda: w5.arm(sched, realm))))
    snap(w5)
    outcomes.append(("cancel5", call(lambda: w5.cancel(sched, realm))))
    snap(w5)
    return outcomes, snaps


def scenario_endpoint_task_reuse(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    manage_b = realm.grant(actor_a, e1[1], actor_b, {"Manage"})
    w = model_cls.new(a, actor_a, 120, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    outcomes.append(("close_e1", call(lambda: realm.close_endpoint(actor_b, manage_b))))
    snap(w)
    outcomes.append(("notify_closed", call(lambda: w.notify(sched, realm))))
    snap(w)
    outcomes.append(("yield_b", sched.yield_current()))
    outcomes.append(("pick_a", wm.pick_one(sched)))
    outcomes.append(("resolve_closed", call(lambda: w.resolve(sched, realm))))
    snap(w)
    e2 = realm.create_endpoint(actor_a, 1)
    outcomes.append(("endpoint_reused", e2[0][0] == e1[0][0] and e2[0][1] == e1[0][1] + 1))
    send2 = realm.grant(actor_a, e2[1], actor_b, {"Send"})
    w2 = model_cls.new(a, actor_a, 121, 1)
    w2.add(sched, e2[1], "Receive")
    outcomes.append(("arm2", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    outcomes.append(("pick_b2", wm.pick_one(sched)))
    outcomes.append(("old_notify", call(lambda: w.notify(sched, realm))))
    outcomes.append(("old_cancel", call(lambda: w.cancel(sched, realm))))
    snap(w2)
    realm.send(actor_b, send2, (0x22,), 1)
    outcomes.append(("notify2", call(lambda: w2.notify(sched, realm))))
    snap(w2)
    outcomes.append(("yield_b2", sched.yield_current()))
    outcomes.append(("pick_a2", wm.pick_one(sched)))
    outcomes.append(("resolve2", call(lambda: w2.resolve(sched, realm))))
    snap(w2)
    outcomes.append(("recv2", call(lambda: realm.receive(actor_a, e2[1]))))
    e3 = realm.create_endpoint(actor_a, 1)
    recv3 = realm.grant(actor_a, e3[1], actor_a, {"Receive"})
    w3 = model_cls.new(a, actor_a, 122, 1)
    w3.add(sched, recv3, "Receive")
    outcomes.append(("arm3", call(lambda: w3.arm(sched, realm))))
    snap(w3)
    outcomes.append(("pick_b3", wm.pick_one(sched)))
    outcomes.append(("revoke3", call(lambda: realm.revoke(actor_a, recv3))))
    outcomes.append(("notify3", call(lambda: w3.notify(sched, realm))))
    snap(w3)
    outcomes.append(("yield_b3", sched.yield_current()))
    outcomes.append(("pick_a3", wm.pick_one(sched)))
    outcomes.append(("resolve3", call(lambda: w3.resolve(sched, realm))))
    snap(w3)
    recv3b = realm.grant(actor_a, e3[1], actor_a, {"Receive"})
    outcomes.append(("handle_reused", recv3b[0] == recv3[0] and recv3b[1] == recv3[1] + 1))
    w4 = model_cls.new(a, actor_a, 123, 1)
    w4.add(sched, recv3b, "Receive")
    outcomes.append(("arm4", call(lambda: w4.arm(sched, realm))))
    snap(w4)
    outcomes.append(("pick_b4", wm.pick_one(sched)))
    outcomes.append(("old_notify3", call(lambda: w3.notify(sched, realm))))
    outcomes.append(("old_cancel3", call(lambda: w3.cancel(sched, realm))))
    snap(w4)
    outcomes.append(("cancel4", call(lambda: w4.cancel(sched, realm))))
    snap(w4)

    sched2 = wm.RealSchedulerModel(wm.sched_cfg(1), SC)
    realm2 = bm.IpcModel(wm.realm_cfg(2), IC)
    outcomes2 = []
    snaps2 = []

    def snap2(w):
        snaps2.append(wm.snapshot(sched2, realm2, w))

    a2 = sched2.spawn(0)
    actor_a2 = wm.actor_of(a2)
    outcomes2.append(("pick_a2", wm.pick_one(sched2)))
    e21 = realm2.create_endpoint(actor_a2, 1)
    w21 = model_cls.new(a2, actor_a2, 55, 1)
    w21.add(sched2, e21[1], "Receive")
    outcomes2.append(("arm21", call(lambda: w21.arm(sched2, realm2))))
    snap2(w21)
    outcomes2.append(("cancel_a2", call(lambda: sched2.cancel(a2))))
    snap2(w21)
    d2 = sched2.spawn(0)
    actor_d2 = wm.actor_of(d2)
    outcomes2.append(("spawn_d2", d2))
    outcomes2.append(("pick_d2", wm.pick_one(sched2)))
    e22 = realm2.create_endpoint(actor_d2, 1)
    w22 = model_cls.new(d2, actor_d2, 55, 1)
    w22.add(sched2, e22[1], "Receive")
    outcomes2.append(("arm22", call(lambda: w22.arm(sched2, realm2))))
    snap2(w22)
    outcomes2.append(("old_notify21", call(lambda: w21.notify(sched2, realm2))))
    outcomes2.append(("old_cancel21", call(lambda: w21.cancel(sched2, realm2))))
    snap2(w22)
    outcomes2.append(("cancel22", call(lambda: w22.cancel(sched2, realm2))))
    snap2(w22)

    sched3 = wm.RealSchedulerModel(wm.sched_cfg(1), SC)
    realm3 = bm.IpcModel(wm.realm_cfg(2), IC)
    outcomes3 = []
    snaps3 = []

    def snap3(w):
        snaps3.append(wm.snapshot(sched3, realm3, w))

    shared_actor = 1
    a3 = sched3.spawn(0)
    outcomes3.append(("pick_a3", wm.pick_one(sched3)))
    e31 = realm3.create_endpoint(shared_actor, 1)
    w31 = model_cls.new(a3, shared_actor, 56, 1)
    w31.add(sched3, e31[1], "Receive")
    outcomes3.append(("arm31", call(lambda: w31.arm(sched3, realm3))))
    snap3(w31)
    outcomes3.append(("cancel_a3", call(lambda: sched3.cancel(a3))))
    d3 = sched3.spawn(0)
    outcomes3.append(("pick_d3", wm.pick_one(sched3)))
    e32 = realm3.create_endpoint(shared_actor, 1)
    w32 = model_cls.new(d3, shared_actor, 57, 1)
    w32.add(sched3, e32[1], "Receive")
    outcomes3.append(("arm32", call(lambda: w32.arm(sched3, realm3))))
    snap3(w32)
    outcomes3.append(("old_notify31", call(lambda: w31.notify(sched3, realm3))))
    snap3(w32)
    outcomes3.append(("cancel32", call(lambda: w32.cancel(sched3, realm3))))
    snap3(w32)
    return outcomes + outcomes2 + outcomes3, snaps + snaps2 + snaps3


def scenario_partial_failure_retry(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(3), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    e2 = realm.create_endpoint(actor_a, 1)
    e3 = realm.create_endpoint(actor_a, 1)
    recv1 = realm.grant(actor_a, e1[1], actor_b, {"Receive"})
    recv2 = realm.grant(actor_a, e2[1], actor_b, {"Receive"})
    recv3 = realm.grant(actor_a, e3[1], actor_b, {"Receive"})
    e4 = realm.create_endpoint(actor_a, 1)
    w_other = model_cls.new(a, actor_a, 110, 1)
    w_other.add(sched, e4[1], "Receive")
    outcomes.append(("arm_other", call(lambda: w_other.arm(sched, realm))))
    snap(w_other)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    w = model_cls.new(b, actor_b, 111, 3)
    w.add(sched, recv1, "Receive")
    w.add(sched, recv2, "Receive")
    w.add(sched, recv3, "Receive")
    outcomes.append(("arm_waitlimit", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("cancel_other", call(lambda: w_other.cancel(sched, realm))))
    snap(w)
    outcomes.append(("arm_retry", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("cancel_w", call(lambda: w.cancel(sched, realm))))
    snap(w)
    outcomes.append(("pick_a2", pick_specific(sched, a)))
    e5 = realm.create_endpoint(actor_a, 1)
    e6 = realm.create_endpoint(actor_a, 1)
    recv6 = realm.grant(actor_a, e6[1], actor_a, {"Receive"})
    outcomes.append(("revoke6", call(lambda: realm.revoke(actor_a, recv6))))
    w2 = model_cls.new(a, actor_a, 112, 2)
    w2.add(sched, e5[1], "Receive")
    w2.add(sched, recv6, "Receive")
    outcomes.append(("arm_revoked", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    w2.clear(sched)
    w2.add(sched, e5[1], "Receive")
    w2.add(sched, e6[1], "Receive")
    outcomes.append(("arm_retry2", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    outcomes.append(("cancel_w2", call(lambda: w2.cancel(sched, realm))))
    snap(w2)
    outcomes.append(("pick_a3", pick_specific(sched, a)))
    e7 = realm.create_endpoint(actor_a, 1)
    e8 = realm.create_endpoint(actor_a, 1)
    forged = (e8[1][0], e8[1][1] + 1)
    w3 = model_cls.new(a, actor_a, 113, 2)
    w3.add(sched, e7[1], "Receive")
    w3.add(sched, forged, "Receive")
    outcomes.append(("arm_stale", call(lambda: w3.arm(sched, realm))))
    snap(w3)
    w3.clear(sched)
    w3.add(sched, e7[1], "Receive")
    w3.add(sched, e8[1], "Receive")
    outcomes.append(("arm_retry3", call(lambda: w3.arm(sched, realm))))
    snap(w3)
    outcomes.append(("cancel_w3", call(lambda: w3.cancel(sched, realm))))
    snap(w3)

    sched_f = wm.FaultScheduler(wm.RealSchedulerModel(wm.sched_cfg(1), SC))
    realm_f = bm.IpcModel(wm.realm_cfg(2), IC)
    outcomes_f = []
    snaps_f = []

    def snap_f(w):
        snaps_f.append(wm.snapshot(sched_f, realm_f, w))

    af = sched_f.spawn(0)
    actor_af = wm.actor_of(af)
    outcomes_f.append(("pick_af", wm.pick_one(sched_f)))
    ef1 = realm_f.create_endpoint(actor_af, 1)
    ef2 = realm_f.create_endpoint(actor_af, 1)
    wf = model_cls.new(af, actor_af, 114, 2)
    wf.add(sched_f, ef1[1], "Receive")
    wf.add(sched_f, ef2[1], "Receive")
    sched_f.fail_block_once = True
    outcomes_f.append(("arm_blockfail", call(lambda: wf.arm(sched_f, realm_f))))
    snap_f(wf)
    outcomes_f.append(("arm_blockretry", call(lambda: wf.arm(sched_f, realm_f))))
    snap_f(wf)
    outcomes_f.append(("cancel_wf", call(lambda: wf.cancel(sched_f, realm_f))))
    snap_f(wf)
    return outcomes + outcomes_f, snaps + snaps_f


def scenario_bug_stale_wakeup_external_wake(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 130, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    outcomes.append(("external_wake", call(lambda: sched.wake_one(130))))
    snap(w)
    e2 = realm.create_endpoint(actor_b, 1)
    w2 = model_cls.new(b, actor_b, 130, 1)
    w2.add(sched, e2[1], "Receive")
    outcomes.append(("arm_w2", call(lambda: w2.arm(sched, realm))))
    snap(w2)
    outcomes.append(("pick_a2", wm.pick_one(sched)))
    realm.send(actor_a, e1[1], (0x11,), 1)
    outcomes.append(("old_notify", call(lambda: w.notify(sched, realm))))
    snap(w)
    snap(w2)
    outcomes.append(("cancel_w2", call(lambda: w2.cancel(sched, realm))))
    snap(w2)
    return outcomes, snaps


def scenario_bug_key_collision_arm(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(3), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    c = sched.spawn(0)
    actor_a, actor_b, actor_c = wm.actor_of(a), wm.actor_of(b), wm.actor_of(c)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w_other = model_cls.new(a, actor_a, 140, 1)
    w_other.add(sched, e1[1], "Receive")
    outcomes.append(("arm_other", call(lambda: w_other.arm(sched, realm))))
    snap(w_other)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    e2 = realm.create_endpoint(actor_b, 1)
    send2 = realm.grant(actor_b, e2[1], actor_c, {"Send"})
    w = model_cls.new(b, actor_b, 140, 1)
    w.add(sched, e2[1], "Receive")
    outcomes.append(("arm_collision", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("yield_if_running", yield_if_running(sched)))
    outcomes.append(("pick_c", wm.pick_one(sched)))
    realm.send(actor_c, send2, (0x22,), 1)
    outcomes.append(("notify_collision", call(lambda: w.notify(sched, realm))))
    snap(w)
    snap(w_other)
    return outcomes, snaps


def scenario_bug_notify_wake_error_leak(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    send1 = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    w = model_cls.new(a, actor_a, 150, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    realm.send(actor_b, send1, (0x11,), 1)
    sched.next_order = wm.bm.U64_MAX
    outcomes.append(("notify_err", call(lambda: w.notify(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_bug_notify_wrong_owner_leak(model_cls):
    sched = wm.FaultScheduler(wm.RealSchedulerModel(wm.sched_cfg(2), SC))
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    send1 = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    w = model_cls.new(a, actor_a, 151, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    realm.send(actor_b, send1, (0x11,), 1)
    sched.set_wake_override(b)
    outcomes.append(("notify_wrong", call(lambda: w.notify(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_bug_cancel_wake_error_leak(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a = wm.actor_of(a)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 152, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    sched.next_order = wm.bm.U64_MAX
    outcomes.append(("cancel_err", call(lambda: w.cancel(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_bug_cancel_wake_none_leak(model_cls):
    sched = wm.FaultScheduler(wm.RealSchedulerModel(wm.sched_cfg(2), SC))
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a = wm.actor_of(a)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 153, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    sched.set_wake_override(None)
    outcomes.append(("cancel_none", call(lambda: w.cancel(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_bug_cancel_wrong_owner_leak(model_cls):
    sched = wm.FaultScheduler(wm.RealSchedulerModel(wm.sched_cfg(2), SC))
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a = wm.actor_of(a)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 154, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    sched.set_wake_override(b)
    outcomes.append(("cancel_wrong", call(lambda: w.cancel(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_bug_init_armed_leak(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(1), SC)
    realm = bm.IpcModel(wm.realm_cfg(2), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    actor_a = wm.actor_of(a)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 161, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("init_armed", call(lambda: w.init(a, actor_a, 162, 1))))
    snap(w)
    return outcomes, snaps


def scenario_documented_add_clear_stale(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(1), SC)
    realm = bm.IpcModel(wm.realm_cfg(2), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    actor_a = wm.actor_of(a)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    w = model_cls.new(a, actor_a, 160, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("cancel_a", call(lambda: sched.cancel(a))))
    outcomes.append(("add_stale", call(lambda: w.add(sched, e1[1], "Receive"))))
    outcomes.append(("clear_stale", call(lambda: w.clear(sched))))
    snap(w)
    outcomes.append(("cancel_cleanup", call(lambda: w.cancel(sched, realm))))
    snap(w)
    return outcomes, snaps


def scenario_documented_resolve_not_running(model_cls):
    sched = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
    realm = bm.IpcModel(wm.realm_cfg(4), IC)
    outcomes = []
    snaps = []

    def snap(w):
        snaps.append(wm.snapshot(sched, realm, w))

    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = wm.actor_of(a), wm.actor_of(b)
    outcomes.append(("pick_a", wm.pick_one(sched)))
    e1 = realm.create_endpoint(actor_a, 1)
    send1 = realm.grant(actor_a, e1[1], actor_b, {"Send"})
    w = model_cls.new(a, actor_a, 170, 1)
    w.add(sched, e1[1], "Receive")
    outcomes.append(("arm", call(lambda: w.arm(sched, realm))))
    snap(w)
    outcomes.append(("pick_b", wm.pick_one(sched)))
    realm.send(actor_b, send1, (0x11,), 1)
    outcomes.append(("notify", call(lambda: w.notify(sched, realm))))
    snap(w)
    outcomes.append(("resolve_early", call(lambda: w.resolve(sched, realm))))
    snap(w)
    outcomes.append(("yield_b", sched.yield_current()))
    outcomes.append(("pick_a", wm.pick_one(sched)))
    outcomes.append(("resolve_late", call(lambda: w.resolve(sched, realm))))
    snap(w)
    return outcomes, snaps


class InterleavingTests(unittest.TestCase):
    def assert_normal(self, scenario):
        actual = scenario(wm.ActualWaitset)
        oracle = scenario(wm.OracleWaitset)
        fixed = scenario(wm.FixedWaitset)
        self.assertEqual(actual, oracle)
        self.assertEqual(fixed, oracle)

    def assert_bug(self, scenario, check):
        actual = scenario(wm.ActualWaitset)
        oracle = scenario(wm.OracleWaitset)
        fixed = scenario(wm.FixedWaitset)
        self.assertNotEqual(actual, oracle)
        self.assertEqual(fixed, oracle)
        check(self, actual, oracle)

    def test_simultaneous_readiness_matches_oracle(self):
        self.assert_normal(scenario_simultaneous_readiness)

    def test_cancellation_races_match_oracle(self):
        self.assert_normal(scenario_cancellation_races)

    def test_revoked_capabilities_match_oracle(self):
        self.assert_normal(scenario_revoked_capabilities)

    def test_endpoint_and_task_reuse_match_oracle(self):
        self.assert_normal(scenario_endpoint_task_reuse)

    def test_partial_registration_failure_and_retry_match_oracle(self):
        self.assert_normal(scenario_partial_failure_retry)

    def test_documented_add_clear_stale_owner_limitation(self):
        self.assert_normal(scenario_documented_add_clear_stale)

    def test_documented_resolve_not_running_retry(self):
        self.assert_normal(scenario_documented_resolve_not_running)

    def test_bug_stale_wakeup_after_external_wake(self):
        def check(test, actual, oracle):
            actual_w = actual[1][-3]
            oracle_w = oracle[1][-3]
            actual_final = actual[1][-1]
            oracle_final = oracle[1][-1]
            self.assertGreater(actual_w["realm"]["counts"]["waiters"],
                               oracle_w["realm"]["counts"]["waiters"])
            self.assertEqual(actual_w["waitset"]["state"], "Blocked")
            self.assertEqual(oracle_w["waitset"]["state"], "Idle")
            self.assertEqual(actual_w["scheduler"]["slots"][1]["state"], "Runnable")
            self.assertEqual(oracle_w["scheduler"]["slots"][1]["state"],
                             ("Blocked", 130))
            self.assertGreater(actual_final["realm"]["counts"]["waiters"],
                               oracle_final["realm"]["counts"]["waiters"])
        self.assert_bug(scenario_bug_stale_wakeup_external_wake, check)

    def test_bug_key_collision_arm_and_stale_wakeup(self):
        def check(test, actual, oracle):
            actual_w = actual[1][-2]
            oracle_w = oracle[1][-2]
            actual_other = actual[1][-1]
            oracle_other = oracle[1][-1]
            self.assertGreater(actual_w["realm"]["counts"]["waiters"],
                               oracle_w["realm"]["counts"]["waiters"])
            self.assertEqual(actual_w["waitset"]["state"], "Blocked")
            self.assertEqual(oracle_w["waitset"]["state"], "Idle")
            self.assertEqual(actual_w["scheduler"]["slots"][0]["state"], "Runnable")
            self.assertEqual(oracle_w["scheduler"]["slots"][0]["state"],
                             ("Blocked", 140))
            self.assertEqual(actual_other["waitset"]["state"], "Blocked")
            self.assertEqual(oracle_other["waitset"]["state"], "Blocked")
        self.assert_bug(scenario_bug_key_collision_arm, check)

    def test_bug_notify_wake_error_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 0)
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 1)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 0)
            self.assertEqual(actual_snap["waitset"]["state"], "Blocked")
            self.assertEqual(oracle_snap["waitset"]["state"], "Idle")
        self.assert_bug(scenario_bug_notify_wake_error_leak, check)

    def test_bug_notify_wrong_owner_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 0)
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 1)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 0)
        self.assert_bug(scenario_bug_notify_wrong_owner_leak, check)

    def test_bug_cancel_wake_error_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 0)
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 1)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 0)
            self.assertEqual(actual_snap["waitset"]["state"], "Blocked")
            self.assertEqual(oracle_snap["waitset"]["state"], "Idle")
        self.assert_bug(scenario_bug_cancel_wake_error_leak, check)

    def test_bug_cancel_wake_none_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 0)
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 1)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 0)
        self.assert_bug(scenario_bug_cancel_wake_none_leak, check)

    def test_bug_cancel_wrong_owner_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 0)
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 1)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 0)
        self.assert_bug(scenario_bug_cancel_wrong_owner_leak, check)

    def test_bug_init_armed_leaks_tokens(self):
        def check(test, actual, oracle):
            actual_snap = actual[1][-1]
            oracle_snap = oracle[1][-1]
            self.assertEqual(actual_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(oracle_snap["realm"]["counts"]["waiters"], 1)
            self.assertEqual(actual_snap["waitset"]["state"], "Idle")
            self.assertEqual(oracle_snap["waitset"]["state"], "Blocked")
            self.assertEqual(actual_snap["waitset"]["live_token_count"], 0)
            self.assertEqual(oracle_snap["waitset"]["live_token_count"], 1)
        self.assert_bug(scenario_bug_init_armed_leak, check)

    def test_published_scheduler_model_slot_fidelity(self):
        # Published blood_model.SchedulerModel allocates MAX_TASKS slots and
        # treats slots outside active max_tasks as not live, matching the
        # actual 16-slot scheduler.blood table.
        published = bm.SchedulerModel(wm.sched_cfg(2), SC)
        self.assertFalse(published.is_live((2, 1)))
        self.assertFalse(published.is_live((15, 1)))
        self.assertFalse(published.is_live((16, 1)))
        corrected = wm.RealSchedulerModel(wm.sched_cfg(2), SC)
        self.assertFalse(corrected.is_live((2, 1)))
        self.assertFalse(corrected.is_live((15, 1)))
        self.assertFalse(corrected.is_live((16, 1)))


if __name__ == "__main__":
    unittest.main()
