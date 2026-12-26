#!/usr/bin/env python3
"""Deterministic lightweight state oracle for the bounded multi-endpoint wait-set.

Adapted from the frozen team-waitset oracle with provenance reads trimmed to
scheduler/IPC and the published `boot/task-guest-v1/tools/blood_model.py`
reference model for the portable candidate. Implements the
same bounded wait-set state machine as `waitset.blood` and checks scenarios and
a bounded interleaving sweep against structural invariants.

No Blood compiler, VM, QEMU, heavy scope, external scratch, Git write,
delegation, or wait is used. No `__pycache__` is created (`-B` supported).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
PUBLISHED_TOOLS = ROOT / "boot/task-guest-v1/tools"
sys.path.insert(0, str(PUBLISHED_TOOLS))
import blood_model as bm  # noqa: E402  (read-only published oracle)

MAX_WAITS = 8
SCENARIO_NAMES = [
    "bounded_config_capacity_clear_init",
    "readiness_before_block_winner_order",
    "blocked_notify_and_resolve_winner",
    "explicit_cancellation",
    "revocation_cancel_or_ready_winner",
    "capacity_rollback_and_revoked_rollback",
    "task_reuse_stale_cleanup",
]


class AdapterError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class OracleAssertionFailure(AssertionError):
    pass


class Trace:
    def __init__(self):
        self.events: list[list] = []
        self.assertions = 0

    def ev(self, *items):
        self.events.append([_jsonable(x) for x in items])

    def need(self, ok: bool, code: str):
        if not ok:
            raise OracleAssertionFailure(code)
        self.assertions += 1


def _jsonable(value):
    if isinstance(value, tuple):
        return [_jsonable(v) for v in value]
    if isinstance(value, (list, dict)):
        return {str(k): _jsonable(v) for k, v in value.items()} if isinstance(value, dict) else [_jsonable(v) for v in value]
    return value


def _err_kind(exc: Exception) -> str:
    if isinstance(exc, (bm.ModelError, AdapterError)):
        return exc.kind
    raise exc


class WaitSetModel:
    """Mechanical model of waitset.blood over published SchedulerModel/IpcModel."""

    def __init__(self, owner, actor, wait_key, capacity, trace: Trace):
        self.trace = trace
        if not (1 <= capacity <= MAX_WAITS) or owner is None or owner[0] < 0 or owner[0] >= 16 or owner[1] == 0 or actor == 0:
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [self._empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    @staticmethod
    def _empty_entry():
        return {
            "present": False, "handle": (0, 0), "kind": "Receive",
            "token": (0, 0), "token_live": False, "cancelled": False,
        }

    @classmethod
    def new(cls, owner, actor, wait_key, capacity, trace):
        w = cls(owner, actor, wait_key, capacity, trace)
        trace.ev("waitset_new", owner, actor, wait_key, capacity)
        return w

    def init(self, owner, actor, wait_key, capacity):
        if not (1 <= capacity <= MAX_WAITS) or owner[1] == 0 or owner[0] < 0 or owner[0] >= 16 or actor == 0:
            raise AdapterError("InvalidConfig")
        self.owner, self.actor, self.wait_key, self.capacity = owner, actor, wait_key, capacity
        self.entries = [self._empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"
        self.trace.ev("waitset_init", owner, actor, wait_key, capacity)

    def live_token_count(self):
        return sum(1 for e in self.entries if e["token_live"])

    def clear_flags(self):
        for e in self.entries:
            e["token_live"] = False
            e["cancelled"] = False

    def release_live_tokens(self, realm):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                try:
                    realm.cancel_wait(self.actor, e["token"])
                    released += 1
                except bm.ModelError:
                    pass
                e["token_live"] = False
        return released

    def cleanup_stale(self, realm):
        self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"

    def rollback_arm(self, realm):
        self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"

    def add(self, sched, handle, kind):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        if self.count >= self.capacity or self.count >= MAX_WAITS:
            raise AdapterError("CapacityExhausted")
        self.entries[self.count] = {
            "present": True, "handle": handle, "kind": kind,
            "token": (0, 0), "token_live": False, "cancelled": False,
        }
        self.count += 1
        self.trace.ev("add", handle, kind, self.count)

    def clear(self, sched):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        self.entries = [self._empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.trace.ev("clear", self.count)

    def arm(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        if self.count == 0:
            raise AdapterError("Empty")
        self.clear_flags()
        ready_found = False
        ready_index = 0
        i = 0
        while i < self.count:
            try:
                outcome = realm.wait(self.actor, self.entries[i]["handle"], self.entries[i]["kind"])
            except bm.ModelError as exc:
                self.rollback_arm(realm)
                self.trace.ev("arm_error", _err_kind(exc))
                raise
            if outcome[0] == "Ready":
                ready_found = True
                ready_index = i
                i = self.count
            else:
                token = outcome[1]
                self.entries[i]["token"] = token
                self.entries[i]["token_live"] = True
                i += 1
        if ready_found:
            released = self.release_live_tokens(realm)
            self.state = "Idle"
            self.trace.ev("arm_ready", ready_index, released)
            return ("Ready", ready_index)
        try:
            blocked = sched.block_current(self.wait_key)
        except bm.ModelError as exc:
            self.rollback_arm(realm)
            self.trace.ev("arm_error", _err_kind(exc))
            raise
        if blocked != self.owner:
            self.rollback_arm(realm)
            self.trace.ev("arm_error", "WrongOwner")
            raise AdapterError("WrongOwner")
        self.state = "Blocked"
        self.trace.ev("arm_blocked", self.wait_key)
        return ("Blocked", None)

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            self.trace.ev("notify_error", "StaleOwner")
            raise AdapterError("StaleOwner")
        if self.state == "Idle":
            self.trace.ev("notify", "NotArmed")
            return ("NotArmed", None)
        if self.state == "Woken":
            self.trace.ev("notify", "AlreadyWoken")
            return ("AlreadyWoken", None)
        ready_found = False
        ready_index = 0
        cancelled_found = False
        cancelled_index = 0
        i = 0
        while i < self.count:
            e = self.entries[i]
            if e["cancelled"]:
                if not cancelled_found:
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = realm.wait_status(self.actor, e["token"])
                except bm.ModelError as exc:
                    if _err_kind(exc) == "StaleWait":
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        self.trace.ev("notify_error", _err_kind(exc))
                        raise
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found = True
                            ready_index = i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        raise AdapterError("InvalidWaitState")
            i += 1
        if not ready_found and not cancelled_found:
            self.trace.ev("notify", "NotReady")
            return ("NotReady", None)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError as exc:
            self.trace.ev("notify_error", _err_kind(exc))
            raise
        if woken is None:
            if not sched.is_live(self.owner):
                self.cleanup_stale(realm)
                self.trace.ev("notify_error", "StaleOwner")
                raise AdapterError("StaleOwner")
            self.cleanup_stale(realm)
            self.trace.ev("notify_error", "WakeupLost")
            raise AdapterError("WakeupLost")
        if woken != self.owner:
            self.trace.ev("notify_error", "WrongOwner")
            raise AdapterError("WrongOwner")
        self.state = "Woken"
        if ready_found:
            self.trace.ev("notify", "Woken", ready_index)
            return ("Woken", ready_index)
        self.trace.ev("notify", "WokenCancelled", cancelled_index)
        return ("WokenCancelled", cancelled_index)

    def resolve(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            self.trace.ev("resolve_error", "StaleOwner")
            raise AdapterError("StaleOwner")
        if self.state != "Woken":
            raise AdapterError("NotWoken")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        ready_found = False
        ready_index = 0
        cancelled_found = False
        cancelled_index = 0
        i = 0
        while i < self.count:
            e = self.entries[i]
            if e["cancelled"]:
                if not cancelled_found:
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = realm.wait_status(self.actor, e["token"])
                except bm.ModelError as exc:
                    if _err_kind(exc) == "StaleWait":
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        self.trace.ev("resolve_error", _err_kind(exc))
                        raise
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found = True
                            ready_index = i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        raise AdapterError("InvalidWaitState")
            i += 1
        released = self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        if ready_found:
            self.trace.ev("resolve", "Winner", ready_index, released)
            return ("Winner", ready_index)
        if cancelled_found:
            self.trace.ev("resolve", "Cancelled", cancelled_index, released)
            return ("Cancelled", cancelled_index)
        self.trace.ev("resolve", "Retry", released)
        return ("Retry", None)

    def cancel(self, sched, realm):
        should_wake = False
        if sched.is_live(self.owner) and self.state == "Blocked":
            try:
                st = sched.state_of(self.owner)
            except bm.ModelError:
                st = None
            if isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key:
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError as exc:
                self.trace.ev("cancel_error", _err_kind(exc))
                raise
            if woken is None:
                self.trace.ev("cancel_error", "WakeupLost")
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                self.trace.ev("cancel_error", "WrongOwner")
                raise AdapterError("WrongOwner")
            woke = True
        released = self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        self.trace.ev("cancel", released, woke)
        return {"cancelled_tokens": released, "woke": woke}


def expect_error(trace: Trace, fn, want: str):
    try:
        fn()
    except (bm.ModelError, AdapterError) as exc:
        got = _err_kind(exc)
        trace.need(got == want, f"expected {want} got {got}")
        return got
    raise OracleAssertionFailure(f"expected error {want}, call succeeded")


def sched_cfg(max_tasks=4):
    return {"max_tasks": max_tasks, "base_slice": 4, "wakeup_credit": 1,
            "starvation_threshold": 100}


def realm_cfg(max_waiters=4, max_endpoints=8, max_handles=32, max_messages=8,
              word_budget=32, max_queue_depth=4, max_message_words=4):
    return {"max_endpoints": max_endpoints, "max_handles": max_handles,
            "max_messages": max_messages, "max_waiters": max_waiters,
            "word_budget": word_budget, "max_queue_depth": max_queue_depth,
            "max_message_words": max_message_words}


def actor_of(tid):
    return bm.actor_of(tid)


def pick_one(sched):
    tid = sched.pick_next()
    if tid is None:
        raise bm.ModelError("NoRunningTask")
    return tid


def check_clean(trace: Trace, sched, realm, w, code: str):
    trace.need(sched.audit_ok(), code + ":sched_audit")
    trace.need(realm.audit() == 0, code + ":realm_audit")
    trace.need(w.state in ("Idle", "Blocked", "Woken"), code + ":state")
    trace.need(w.count <= w.capacity <= MAX_WAITS, code + ":capacity")
    if w.state == "Idle":
        trace.need(w.live_token_count() == 0, code + ":idle_no_tokens")
    trace.need(realm.counts()["waiters"] <= w.live_token_count(), code + ":waiter_bound")
    if w.state == "Idle":
        trace.need(realm.counts()["waiters"] == 0, code + ":idle_waiters_zero")


def scenario_bounded(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(2), sc)
    realm = bm.IpcModel(realm_cfg(4), ic)
    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = actor_of(a), actor_of(b)
    trace.need(pick_one(sched) == a, "bound:pick_a")
    for cap in (0, MAX_WAITS + 1):
        expect_error(trace, lambda c=cap: WaitSetModel.new(a, actor_a, 1, c, trace), "InvalidConfig")
    bad_owner = (0, 0)
    expect_error(trace, lambda: WaitSetModel.new(bad_owner, actor_a, 1, 1, trace), "InvalidConfig")
    bad_slot = (16, 1)
    expect_error(trace, lambda: WaitSetModel.new(bad_slot, actor_a, 1, 1, trace), "InvalidConfig")
    expect_error(trace, lambda: WaitSetModel.new(a, 0, 1, 1, trace), "InvalidConfig")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    e2, h2 = realm.create_endpoint(actor_a, 1)
    w = WaitSetModel.new(a, actor_a, 55, 2, trace)
    trace.need(w.state == "Idle" and w.count == 0 and w.live_token_count() == 0, "bound:init")
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    trace.need(w.count == 2, "bound:two")
    expect_error(trace, lambda: w.add(sched, h1, "Send"), "CapacityExhausted")
    trace.need(w.count == 2 and w.live_token_count() == 0, "bound:add_atomic")
    trace.need(realm.counts()["waiters"] == 0 and sched.current == a, "bound:no_waiters")
    w.clear(sched)
    trace.need(w.count == 0, "bound:clear")
    w.add(sched, h2, "Receive")
    w.init(a, actor_a, 66, 1)
    trace.need(w.wait_key == 66 and w.capacity == 1 and w.count == 0, "bound:init_reset")
    rep = w.cancel(sched, realm)
    trace.need(rep == {"cancelled_tokens": 0, "woke": False}, "bound:idle_cancel")
    check_clean(trace, sched, realm, w, "bound")


def scenario_readiness(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(2), sc)
    realm = bm.IpcModel(realm_cfg(4), ic)
    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = actor_of(a), actor_of(b)
    trace.need(pick_one(sched) == a, "ready:pick_a")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    e2, h2 = realm.create_endpoint(actor_a, 1)
    e3, h3 = realm.create_endpoint(actor_a, 1)
    s1 = realm.grant(actor_a, h1, actor_b, {"Send"})
    s2 = realm.grant(actor_a, h2, actor_b, {"Send"})
    s3 = realm.grant(actor_a, h3, actor_b, {"Send"})
    w = WaitSetModel.new(a, actor_a, 70, 3, trace)
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    w.add(sched, h3, "Receive")
    realm.send(actor_b, s3, (0x33,), 1)
    out = w.arm(sched, realm)
    trace.need(out == ("Ready", 2), "ready:winner2")
    trace.need(realm.counts()["waiters"] == 0 and w.live_token_count() == 0, "ready:no_tokens")
    trace.need(w.state == "Idle" and sched.current == a, "ready:no_block")
    trace.need(sched.state_of(a) == "Running", "ready:still_running")
    trace.need(sched.waiter_count(70) == 0 and sched.blocked_count() == 0, "ready:no_wait_key")
    m3 = realm.receive(actor_a, h3)
    trace.need(m3["payload"] == ((0x33, 0, 0, 0), 1), "ready:message_preserved")
    realm.send(actor_b, s1, (0x11,), 1)
    realm.send(actor_b, s2, (0x22,), 1)
    out = w.arm(sched, realm)
    trace.need(out == ("Ready", 0), "ready:lowest_ready")
    trace.need(realm.counts()["waiters"] == 0 and realm.counts()["messages"] == 2, "ready:both_queued")
    trace.need(sched.current == a, "ready:no_block2")
    w.clear(sched)
    w.add(sched, h2, "Receive")
    w.add(sched, h1, "Receive")
    out = w.arm(sched, realm)
    trace.need(out == ("Ready", 0), "ready:configured_order")
    trace.need(realm.counts()["messages"] == 2 and realm.counts()["waiters"] == 0, "ready:queued_intact")
    m2 = realm.receive(actor_a, h2)
    m1 = realm.receive(actor_a, h1)
    trace.need(m2["payload"][0][0] == 0x22 and m1["payload"][0][0] == 0x11, "ready:fifo_payload")
    trace.need(realm.counts()["messages"] == 0, "ready:empty")
    check_clean(trace, sched, realm, w, "ready")


def scenario_blocked_notify(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(2), sc)
    realm = bm.IpcModel(realm_cfg(4), ic)
    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a, actor_b = actor_of(a), actor_of(b)
    trace.need(pick_one(sched) == a, "notify:pick_a")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    e2, h2 = realm.create_endpoint(actor_a, 1)
    e3, h3 = realm.create_endpoint(actor_a, 1)
    s1 = realm.grant(actor_a, h1, actor_b, {"Send"})
    s2 = realm.grant(actor_a, h2, actor_b, {"Send"})
    s3 = realm.grant(actor_a, h3, actor_b, {"Send"})
    w = WaitSetModel.new(a, actor_a, 77, 3, trace)
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    w.add(sched, h3, "Receive")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "notify:blocked")
    trace.need(realm.counts()["waiters"] == 3 and w.live_token_count() == 3, "notify:tokens")
    trace.need(w.state == "Blocked" and sched.waiter_count(77) == 1, "notify:wait_key")
    trace.need(sched.state_of(a) == ("Blocked", 77), "notify:task_blocked")
    trace.need(pick_one(sched) == b, "notify:pick_b")
    trace.need(w.notify(sched, realm) == ("NotReady", None), "notify:not_ready")
    trace.need(sched.waiter_count(77) == 1 and w.state == "Blocked", "notify:not_ready_state")
    trace.need(realm.counts()["waiters"] == 3, "notify:not_ready_waiters")
    realm.send(actor_b, s2, (0x22,), 1)
    trace.need(w.notify(sched, realm) == ("Woken", 1), "notify:woke_1")
    trace.need(w.state == "Woken" and sched.waiter_count(77) == 0, "notify:woken_state")
    trace.need(sched.state_of(a) == "Runnable", "notify:owner_runnable")
    trace.need(realm.counts()["waiters"] == 3, "notify:tokens_until_resolve")
    trace.need(w.notify(sched, realm) == ("AlreadyWoken", None), "notify:already_woken")
    realm.send(actor_b, s1, (0x11,), 1)
    trace.need(sched.yield_current() == b, "notify:yield_b")
    trace.need(pick_one(sched) == a, "notify:pick_a")
    trace.need(w.resolve(sched, realm) == ("Winner", 0), "notify:winner_0")
    trace.need(w.state == "Idle" and w.live_token_count() == 0, "notify:idle")
    trace.need(realm.counts()["waiters"] == 0, "notify:waiters_zero")
    trace.need(realm.counts()["messages"] == 2 and realm.counts()["words"] == 2, "notify:messages")
    m1 = realm.receive(actor_a, h1)
    m2 = realm.receive(actor_a, h2)
    trace.need(m1["payload"][0][0] == 0x11 and m2["payload"][0][0] == 0x22, "notify:payloads")
    trace.need(realm.counts()["messages"] == 0, "notify:drained")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "notify:rearm_blocked")
    trace.need(realm.counts()["waiters"] == 3 and sched.waiter_count(77) == 1, "notify:rearm_token")
    trace.need(pick_one(sched) == b, "notify:pick_b2")
    realm.send(actor_b, s3, (0x33,), 1)
    trace.need(w.notify(sched, realm) == ("Woken", 2), "notify:woke_2")
    trace.need(sched.yield_current() == b, "notify:yield_b2")
    trace.need(pick_one(sched) == a, "notify:pick_a2")
    trace.need(w.resolve(sched, realm) == ("Winner", 2), "notify:winner_2")
    m3 = realm.receive(actor_a, h3)
    trace.need(m3["payload"][0][0] == 0x33 and realm.counts()["messages"] == 0, "notify:payload3")
    trace.need(sched.exit_current() == a, "notify:exit_a")
    trace.need(pick_one(sched) == b, "notify:pick_b_exit")
    trace.need(sched.exit_current() == b, "notify:exit_b")
    trace.need(sched.active_count() == 0, "notify:empty")
    check_clean(trace, sched, realm, w, "notify")


def scenario_cancel(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(2), sc)
    realm = bm.IpcModel(realm_cfg(4), ic)
    a = sched.spawn(0)
    b = sched.spawn(0)
    actor_a = actor_of(a)
    trace.need(pick_one(sched) == a, "cancel:pick_a")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    e2, h2 = realm.create_endpoint(actor_a, 1)
    w = WaitSetModel.new(a, actor_a, 88, 2, trace)
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "cancel:blocked")
    trace.need(realm.counts()["waiters"] == 2 and sched.waiter_count(88) == 1, "cancel:state")
    trace.need(pick_one(sched) == b, "cancel:pick_b")
    rep = w.cancel(sched, realm)
    trace.need(rep == {"cancelled_tokens": 2, "woke": True}, "cancel:report1")
    trace.need(realm.counts()["waiters"] == 0 and w.live_token_count() == 0, "cancel:no_tokens")
    trace.need(w.state == "Idle" and sched.waiter_count(88) == 0, "cancel:idle")
    trace.need(sched.state_of(a) == "Runnable", "cancel:a_runnable")
    trace.need(w.cancel(sched, realm) == {"cancelled_tokens": 0, "woke": False}, "cancel:idle_again")
    expect_error(trace, lambda: w.resolve(sched, realm), "NotWoken")
    trace.need(sched.yield_current() == b, "cancel:yield_b")
    trace.need(pick_one(sched) == a, "cancel:pick_a")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "cancel:rearm")
    trace.need(realm.counts()["waiters"] == 2 and sched.waiter_count(88) == 1, "cancel:rearm_state")
    rep2 = w.cancel(sched, realm)
    trace.need(rep2 == {"cancelled_tokens": 2, "woke": True}, "cancel:report2")
    trace.need(realm.counts()["waiters"] == 0 and sched.waiter_count(88) == 0, "cancel:clean2")
    expect_error(trace, lambda: w.resolve(sched, realm), "NotWoken")
    check_clean(trace, sched, realm, w, "cancel")


def scenario_revocation(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(3), sc)
    realm = bm.IpcModel(realm_cfg(6), ic)
    b = sched.spawn(0)
    a = sched.spawn(0)
    actor_a, actor_b = actor_of(a), actor_of(b)
    trace.need(pick_one(sched) == b, "revoke:pick_b")
    e1, r1 = realm.create_endpoint(actor_b, 1)
    e2, r2 = realm.create_endpoint(actor_b, 1)
    e3, r3 = realm.create_endpoint(actor_b, 1)
    recv1 = realm.grant(actor_b, r1, actor_a, {"Receive"})
    recv2 = realm.grant(actor_b, r2, actor_a, {"Receive"})
    recv3 = realm.grant(actor_b, r3, actor_a, {"Receive"})
    trace.need(sched.yield_current() == b, "revoke:yield_b")
    trace.need(pick_one(sched) == a, "revoke:pick_a")
    w = WaitSetModel.new(a, actor_a, 99, 3, trace)
    w.add(sched, recv1, "Receive")
    w.add(sched, recv2, "Receive")
    w.add(sched, recv3, "Receive")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "revoke:blocked")
    trace.need(realm.counts()["waiters"] == 3 and sched.waiter_count(99) == 1, "revoke:state")
    trace.need(pick_one(sched) == b, "revoke:pick_b2")
    trace.need(realm.revoke(actor_b, recv1) == 1, "revoke:revoked1")
    trace.need(realm.counts()["waiters"] == 2, "revoke:token_cancelled")
    trace.need(w.notify(sched, realm) == ("WokenCancelled", 0), "revoke:woken_cancelled")
    trace.need(w.state == "Woken" and sched.waiter_count(99) == 0, "revoke:woken_state")
    trace.need(sched.yield_current() == b, "revoke:yield_b2")
    trace.need(pick_one(sched) == a, "revoke:pick_a2")
    trace.need(w.resolve(sched, realm) == ("Cancelled", 0), "revoke:resolve_cancelled")
    trace.need(realm.counts()["waiters"] == 0 and w.state == "Idle", "revoke:cleaned")
    expect_error(trace, lambda: realm.receive(actor_a, recv1), "RevokedHandle")
    trace.need(sched.exit_current() == a, "revoke:exit_a")
    d = sched.spawn(0)
    actor_d = actor_of(d)
    trace.need(pick_one(sched) == b, "revoke:pick_b3")
    e4, r4 = realm.create_endpoint(actor_b, 1)
    e5, r5 = realm.create_endpoint(actor_b, 1)
    recv4 = realm.grant(actor_b, r4, actor_d, {"Receive"})
    recv5 = realm.grant(actor_b, r5, actor_d, {"Receive"})
    trace.need(sched.yield_current() == b, "revoke:yield_b3")
    trace.need(pick_one(sched) == d, "revoke:pick_d")
    w2 = WaitSetModel.new(d, actor_d, 101, 2, trace)
    w2.add(sched, recv4, "Receive")
    w2.add(sched, recv5, "Receive")
    trace.need(w2.arm(sched, realm) == ("Blocked", None), "revoke:blocked2")
    trace.need(realm.counts()["waiters"] == 2 and sched.waiter_count(101) == 1, "revoke:state2")
    trace.need(pick_one(sched) == b, "revoke:pick_b4")
    realm.send(actor_b, r5, (0x77,), 1)
    trace.need(realm.revoke(actor_b, recv4) == 1, "revoke:revoked4")
    trace.need(w2.notify(sched, realm) == ("Woken", 1), "revoke:ready_beats_cancel")
    trace.need(sched.yield_current() == b, "revoke:yield_b4")
    trace.need(pick_one(sched) == d, "revoke:pick_d2")
    trace.need(w2.resolve(sched, realm) == ("Winner", 1), "revoke:resolve_winner1")
    trace.need(realm.counts()["waiters"] == 0 and w2.state == "Idle", "revoke:clean2")
    msg = realm.receive(actor_d, recv5)
    trace.need(msg["payload"][0][0] == 0x77, "revoke:payload")
    check_clean(trace, sched, realm, w2, "revoke")


def scenario_rollback(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(1), sc)
    realm = bm.IpcModel(realm_cfg(2), ic)
    a = sched.spawn(0)
    actor_a = actor_of(a)
    trace.need(pick_one(sched) == a, "rollback:pick_a")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    e2, h2 = realm.create_endpoint(actor_a, 1)
    e3, h3 = realm.create_endpoint(actor_a, 1)
    w = WaitSetModel.new(a, actor_a, 111, 3, trace)
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    w.add(sched, h3, "Receive")
    expect_error(trace, lambda: w.arm(sched, realm), "WaitLimit")
    trace.need(realm.counts()["waiters"] == 0 and w.live_token_count() == 0, "rollback:waiters_zero")
    trace.need(w.state == "Idle" and sched.current == a, "rollback:owner_running")
    trace.need(sched.waiter_count(111) == 0 and sched.blocked_count() == 0, "rollback:no_block")
    check_clean(trace, sched, realm, w, "rollback1")
    w.clear(sched)
    w.add(sched, h1, "Receive")
    w.add(sched, h2, "Receive")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "rollback:fit_two")
    trace.need(realm.counts()["waiters"] == 2 and w.live_token_count() == 2, "rollback:two_tokens")
    expect_error(trace, lambda: w.add(sched, h3, "Receive"), "Busy")
    trace.need(w.count == 2 and realm.counts()["waiters"] == 2, "rollback:busy_atomic")
    rep = w.cancel(sched, realm)
    trace.need(rep == {"cancelled_tokens": 2, "woke": True}, "rollback:cancel")
    trace.need(realm.counts()["waiters"] == 0 and w.state == "Idle", "rollback:cancel_clean")
    trace.need(w.notify(sched, realm) == ("NotArmed", None), "rollback:not_armed")
    expect_error(trace, lambda: w.arm(sched, realm), "NotRunning")
    trace.need(realm.counts()["waiters"] == 0 and w.state == "Idle", "rollback:not_running_atomic")
    trace.need(pick_one(sched) == a, "rollback:pick_a2")
    e4, r4 = realm.create_endpoint(actor_a, 1)
    recv4 = realm.grant(actor_a, r4, actor_a, {"Receive"})
    trace.need(realm.revoke(actor_a, recv4) == 1, "rollback:revoked")
    w.clear(sched)
    w.add(sched, h1, "Receive")
    w.add(sched, recv4, "Receive")
    expect_error(trace, lambda: w.arm(sched, realm), "RevokedHandle")
    trace.need(realm.counts()["waiters"] == 0 and w.live_token_count() == 0, "rollback:revoked_zero")
    trace.need(w.state == "Idle" and sched.current == a, "rollback:revoked_idle")
    trace.need(sched.waiter_count(111) == 0, "rollback:revoked_no_block")
    check_clean(trace, sched, realm, w, "rollback2")
    sched.cancel(a)
    trace.need(sched.active_count() == 0 and sched.audit_ok(), "rollback:exit")


def scenario_task_reuse(sc, ic, trace: Trace):
    sched = bm.SchedulerModel(sched_cfg(1), sc)
    realm = bm.IpcModel(realm_cfg(2), ic)
    a = sched.spawn(0)
    actor_a = actor_of(a)
    trace.need(pick_one(sched) == a, "reuse:pick_a")
    e1, h1 = realm.create_endpoint(actor_a, 1)
    w = WaitSetModel.new(a, actor_a, 55, 1, trace)
    w.add(sched, h1, "Receive")
    trace.need(w.arm(sched, realm) == ("Blocked", None), "reuse:blocked")
    trace.need(realm.counts()["waiters"] == 1 and sched.waiter_count(55) == 1, "reuse:state")
    sched.cancel(a)
    trace.need(not sched.is_live(a) and sched.active_count() == 0, "reuse:cancelled")
    trace.need(sched.waiter_count(55) == 0 and realm.counts()["waiters"] == 1, "reuse:orphan_token")
    expect_error(trace, lambda: w.notify(sched, realm), "StaleOwner")
    trace.need(realm.counts()["waiters"] == 0 and w.live_token_count() == 0, "reuse:notify_cleaned")
    trace.need(w.state == "Idle", "reuse:idle")
    d = sched.spawn(0)
    actor_d = actor_of(d)
    trace.need(d[0] == a[0] and d[1] == a[1] + 1, "reuse:generation")
    trace.need(actor_d != actor_a and sched.is_live(d) and not sched.is_live(a), "reuse:new_live")
    expect_error(trace, lambda: w.add(sched, h1, "Receive"), "StaleOwner")
    expect_error(trace, lambda: w.arm(sched, realm), "StaleOwner")
    expect_error(trace, lambda: w.resolve(sched, realm), "StaleOwner")
    stale_rep = w.cancel(sched, realm)
    trace.need(stale_rep == {"cancelled_tokens": 0, "woke": False}, "reuse:stale_cancel")
    trace.need(w.count == 1 and w.live_token_count() == 0, "reuse:old_unchanged")
    trace.need(pick_one(sched) == d, "reuse:pick_d")
    e2, h2 = realm.create_endpoint(actor_d, 1)
    w2 = WaitSetModel.new(d, actor_d, 66, 1, trace)
    w2.add(sched, h2, "Receive")
    trace.need(w2.arm(sched, realm) == ("Blocked", None), "reuse:new_blocked")
    trace.need(realm.counts()["waiters"] == 1 and sched.waiter_count(66) == 1, "reuse:new_tokens")
    expect_error(trace, lambda: w.notify(sched, realm), "StaleOwner")
    trace.need(realm.counts()["waiters"] == 1 and w2.live_token_count() == 1, "reuse:old_no_effect")
    rep2 = w2.cancel(sched, realm)
    trace.need(rep2 == {"cancelled_tokens": 1, "woke": True}, "reuse:new_cancel")
    trace.need(realm.counts()["waiters"] == 0 and w2.state == "Idle", "reuse:new_clean")
    trace.need(pick_one(sched) == d, "reuse:pick_d2")
    expect_error(trace, lambda: w2.resolve(sched, realm), "NotWoken")
    check_clean(trace, sched, realm, w2, "reuse")


SCENARIOS = [
    scenario_bounded,
    scenario_readiness,
    scenario_blocked_notify,
    scenario_cancel,
    scenario_revocation,
    scenario_rollback,
    scenario_task_reuse,
]


def explore_bounded(sc, ic):
    """Deterministic bounded serialized action sweep over a blocked two-entry wait set."""
    actions = ["send1", "send2", "revoke1", "notify"]
    max_len = 3
    traces = []
    total_assertions = 0
    total_events = 0
    woken_sequences = 0
    cancelled_sequences = 0
    lost_wakeup_checks = 0

    def gen(prefix):
        yield tuple(prefix)
        if len(prefix) < max_len:
            for action in actions:
                yield from gen(prefix + [action])

    sequences = list(gen([]))
    for seq in sequences:
        trace = Trace()
        sched = bm.SchedulerModel(sched_cfg(1), sc)
        realm = bm.IpcModel(realm_cfg(4), ic)
        a = sched.spawn(0)
        actor_a = actor_of(a)
        actor_b = 0x99
        trace.need(pick_one(sched) == a, "explore:pick")
        e1, r1 = realm.create_endpoint(actor_a, 1)
        e2, r2 = realm.create_endpoint(actor_a, 1)
        send1 = realm.grant(actor_a, r1, actor_b, {"Send"})
        send2 = realm.grant(actor_a, r2, actor_b, {"Send"})
        recv1 = realm.grant(actor_a, r1, actor_a, {"Receive"})
        recv2 = realm.grant(actor_a, r2, actor_a, {"Receive"})
        w = WaitSetModel.new(a, actor_a, 123, 2, trace)
        w.add(sched, recv1, "Receive")
        w.add(sched, recv2, "Receive")
        trace.need(w.arm(sched, realm) == ("Blocked", None), "explore:blocked")
        for action in seq:
            if action == "send1":
                try:
                    realm.send(actor_b, send1, (1,), 1)
                except bm.ModelError as exc:
                    trace.need(_err_kind(exc) == "Backpressure", "explore:send1_err")
            elif action == "send2":
                try:
                    realm.send(actor_b, send2, (2,), 1)
                except bm.ModelError as exc:
                    trace.need(_err_kind(exc) == "Backpressure", "explore:send2_err")
            elif action == "revoke1":
                try:
                    realm.revoke(actor_a, recv1)
                except bm.ModelError as exc:
                    trace.need(_err_kind(exc) in ("RevokedHandle", "StaleHandle"), "explore:revoke_err")
            else:
                w.notify(sched, realm)
            check_clean(trace, sched, realm, w, "explore:" + "+".join(seq))
        if w.state == "Blocked" and seq and seq[-1] == "notify":
            # No lost wakeup: a final notify on a still-blocked set observed no
            # ready and no cancelled entry.
            for e in w.entries[:w.count]:
                if e["cancelled"]:
                    raise OracleAssertionFailure("lost_wakeup:cancelled")
                if e["token_live"]:
                    st = realm.wait_status(w.actor, e["token"])
                    if st != "Waiting":
                        raise OracleAssertionFailure(f"lost_wakeup:{st}")
            lost_wakeup_checks += 1
        if w.state == "Woken":
            woken_sequences += 1
            expected_ready = None
            expected_cancel = None
            for i, e in enumerate(w.entries[:w.count]):
                if e["cancelled"]:
                    if expected_cancel is None:
                        expected_cancel = i
                elif e["token_live"]:
                    st = realm.wait_status(w.actor, e["token"])
                    if st == "Ready" and expected_ready is None:
                        expected_ready = i
                    elif st in ("Cancelled", "Stale") and expected_cancel is None:
                        expected_cancel = i
            trace.need(pick_one(sched) == a, "explore:pick_owner")
            result = w.resolve(sched, realm)
            if expected_ready is not None:
                trace.need(result == ("Winner", expected_ready), "explore:expected_ready")
            elif expected_cancel is not None:
                cancelled_sequences += 1
                trace.need(result == ("Cancelled", expected_cancel), "explore:expected_cancel")
            else:
                trace.need(result == ("Retry", None), "explore:expected_retry")
            trace.need(w.state == "Idle" and w.live_token_count() == 0, "explore:resolved_idle")
            trace.need(realm.counts()["waiters"] == 0, "explore:resolved_waiters")
        # Always cancel/cleanup and check no leaked state.
        if w.state != "Idle":
            w.cancel(sched, realm)
            trace.need(w.state == "Idle", "explore:cancel_idle")
        check_clean(trace, sched, realm, w, "explore_final:" + "+".join(seq))
        traces.append({
            "seq": list(seq),
            "state": w.state,
            "events": len(trace.events),
            "assertions": trace.assertions,
        })
        total_assertions += trace.assertions
        total_events += len(trace.events)
    return {
        "alphabet": actions,
        "max_length": max_len,
        "sequences": len(sequences),
        "total_assertions": total_assertions,
        "total_events": total_events,
        "woken_sequences": woken_sequences,
        "cancelled_sequences": cancelled_sequences,
        "lost_wakeup_checks": lost_wakeup_checks,
        "trace_sha256": hashlib.sha256(
            json.dumps(traces, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    }


def parse_waitset_source(path: Path):
    text = path.read_text(encoding="utf-8")
    anchors = [
        "namespace waitset;",
        "pub const MAX_WAITS: u64 = 8u64;",
        "pub enum WaitsetError {",
        "pub enum WaitsetState {",
        "pub enum ArmOutcome {",
        "pub enum NotifyOutcome {",
        "pub enum Resolution {",
        "pub struct CancelReport {",
        "pub struct Waitset {",
        "pub fn Waitset.new(",
        "pub fn Waitset.init(",
        "pub fn Waitset.add(",
        "pub fn Waitset.clear(",
        "pub fn Waitset.arm(",
        "pub fn Waitset.notify(",
        "pub fn Waitset.resolve(",
        "pub fn Waitset.cancel(",
        "r.wait(w.actor, w.entries[i].handle, w.entries[i].kind)",
        "r.wait_status(w.actor, w.entries[i].token)",
        "r.cancel_wait(actor, token)",
        "s.block_current(w.wait_key)",
        "s.wake_one(w.wait_key)",
        "s.is_live(w.owner)",
        "s.current()",
        "s.task_state(w.owner)",
    ]
    for anchor in anchors:
        if anchor not in text:
            raise SystemExit(f"waitset source anchor missing: {anchor}")
    return {"sha256": hashlib.sha256(text.encode()).hexdigest(), "anchors": len(anchors)}


def sha256_file(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(LANE / "evidence" / "oracle.json"))
    args = parser.parse_args()
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = LANE / out_path
    resolved = out_path.resolve(strict=False)
    if not resolved.is_relative_to(LANE.resolve()):
        print("refusing output outside waitset lane", file=sys.stderr)
        return 2
    sched_path = ROOT / "components/scheduler/scheduler.blood"
    ipc_path = ROOT / "components/ipc/ipc.blood"
    sc = bm.parse_scheduler_source(sched_path)
    ic = bm.parse_ipc_source(ipc_path)
    adapter_info = parse_waitset_source(LANE / "waitset.blood")

    scenario_results = []
    total_assertions = 0
    total_events = 0
    trace_digests = {}
    for name, fn in zip(SCENARIO_NAMES, SCENARIOS):
        trace = Trace()
        fn(sc, ic, trace)
        scenario_results.append({
            "name": name,
            "events": len(trace.events),
            "assertions": trace.assertions,
            "trace_sha256": hashlib.sha256(
                json.dumps(trace.events, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        })
        trace_digests[name] = trace.events
        total_assertions += trace.assertions
        total_events += len(trace.events)
    exploration = explore_bounded(sc, ic)
    result = {
        "schema": 1,
        "type": "waitset_lightweight_oracle",
        "status": "PASS",
        "scope": (
            "host-static deterministic Python state oracle over actual published "
            "components/scheduler, components/ipc, and the published lightweight "
            "blood_model.py reference model; not Blood compiler/VM execution, kernel "
            "enforcement, or booted-OS evidence"
        ),
        "adapter_source": adapter_info,
        "published_inputs": {
            "components/scheduler/scheduler.blood": sha256_file(sched_path),
            "components/ipc/ipc.blood": sha256_file(ipc_path),
            "boot/task-guest-v1/tools/blood_model.py": sha256_file(PUBLISHED_TOOLS / "blood_model.py"),
        },
        "constants": {
            "MAX_WAITS": MAX_WAITS,
            "scheduler_MAX_TASKS": sc["MAX_TASKS"],
            "ipc_MAX_WAITERS": ic["MAX_WAITERS"],
        },
        "scenarios": scenario_results,
        "scenario_total": {"count": len(scenario_results), "events": total_events,
                           "assertions": total_assertions},
        "bounded_exploration": exploration,
        "trace_sha256": hashlib.sha256(
            json.dumps(trace_digests, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "non_claims": [
            "no Blood compiler/type/lint/VM/native run",
            "no QEMU, kernel enforcement, booted-OS, hardware, or security claim",
            "read-only published scheduler/IPC and reference model; no sibling writes",
            "serialized single-owner host assumption is explicit, not thread-safe concurrency",
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"oracle: PASS scenarios={len(scenario_results)} "
          f"assertions={total_assertions} events={total_events} "
          f"explore_sequences={exploration['sequences']} "
          f"explore_assertions={exploration['total_assertions']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
