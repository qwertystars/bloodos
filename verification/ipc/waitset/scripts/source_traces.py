#!/usr/bin/env python3
"""Independent source-linked transition traces for the corrected waitset.

This is a lightweight source-mirror trace harness, not Blood execution and not a
second oracle. Scheduler/IPC transitions come from the published reference model
(`boot/task-guest-v1/tools/blood_model.py`), which is pinned/read-only here. The
waitset mirror is kept minimal and every trace step records line links into the
actual `waitset.blood`, `scheduler.blood`, and `ipc.blood` sources. Invariants are
checked against concrete realm waiter-token sets, scheduler task state, and the
public waitset snapshots; authoritative execution is staged as native Blood
regressions in `waitset_tests.blood` for the deferred gated slot.

No Blood compiler/build/VM/native, QEMU, scope, external scratch, Git write,
worktree, delegation, or wait is used. Writes stay inside this lane.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
PUBLISHED = ROOT / "boot/task-guest-v1/tools"
if str(PUBLISHED) not in sys.path:
    sys.path.insert(0, str(PUBLISHED))
import blood_model as bm  # noqa: E402

SCHED = ROOT / "components/scheduler/scheduler.blood"
IPC = ROOT / "components/ipc/ipc.blood"
WAITSET = LANE / "waitset.blood"
EVIDENCE = LANE / "evidence"
TRACES = EVIDENCE / "traces"
U64_MAX = (1 << 64) - 1


class AdapterError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class Sink:
    def stop(self):
        pass


class FailSink:
    def __init__(self, exc):
        self.exc = exc

    def stop(self):
        pass


def source_index(path: Path, names: list[str]) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    out = {}
    for name in names:
        pat = re.compile(rf"^(?:pub |priv )?fn {re.escape(name)}\(", re.MULTILINE)
        m = pat.search(text)
        if not m:
            raise SystemExit(f"missing source function {name} in {path}")
        out[name] = text[:m.start()].count("\n") + 1
    return out


WAITSET_FNS = source_index(WAITSET, [
    "Waitset.arm", "Waitset.notify", "Waitset.resolve", "Waitset.cancel",
    "release_blocked_tokens", "release_live_tokens", "cleanup_stale",
    "owner_blocked_on_key", "cancel_token",
])
SCHED_FNS = source_index(SCHED, [
    "Scheduler.block_current", "Scheduler.wake_one", "Scheduler.cancel",
    "Scheduler.task_state", "Scheduler.waiter_count", "Scheduler.pick_next",
    "Scheduler.spawn", "Scheduler.exit_current", "Scheduler.yield_current",
    "order_can_advance",
])
IPC_FNS = source_index(IPC, [
    "Realm.wait", "Realm.wait_status", "Realm.cancel_wait", "Realm.send",
    "Realm.receive", "Realm.close_endpoint", "Realm.revoke",
    "find_reusable_wait", "cancel_dead_waits",
])


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def link(path: Path, fns: dict[str, int], *names: str) -> str:
    rel = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path.relative_to(LANE)
    return rel.as_posix() + ":" + ",".join(f"{n}@L{fns[n]}" for n in names)


# --- minimal source mirror of waitset.blood (trace execution only) ---------

def empty_entry():
    return {
        "present": False, "handle": (0, 0), "kind": "Receive", "token": (0, 0),
        "token_live": False, "cancelled": False,
    }


def same_task(a, b):
    return a[0] == b[0] and a[1] == b[1]


class TraceWaitset:
    MAX_WAITS = 8

    def __init__(self, owner, actor, wait_key, capacity):
        if not (1 <= capacity <= self.MAX_WAITS and 0 <= owner[0] < 16
                and owner[1] != 0 and actor != 0):
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [empty_entry() for _ in range(self.MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    def add(self, sched, handle, kind):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        if self.count >= self.capacity or self.count >= self.MAX_WAITS:
            raise AdapterError("CapacityExhausted")
        self.entries[self.count] = {
            "present": True, "handle": handle, "kind": kind, "token": (0, 0),
            "token_live": False, "cancelled": False,
        }
        self.count += 1

    def live_token_count(self):
        return sum(1 for e in self.entries if e["token_live"])

    def entry_info(self, index):
        if index >= self.count or index >= self.MAX_WAITS:
            return None
        e = self.entries[index]
        return {"present": e["present"], "handle": e["handle"], "kind": e["kind"],
                "token_live": e["token_live"], "cancelled": e["cancelled"]}

    def _owner_blocked(self, sched):
        try:
            st = sched.state_of(self.owner)
        except bm.ModelError:
            return False
        return isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key

    def _cancel_token(self, realm, token):
        try:
            realm.cancel_wait(self.actor, token)
            return True
        except bm.ModelError:
            return False

    def _release_live(self, realm):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self._cancel_token(realm, e["token"]):
                    released += 1
                e["token_live"] = False
        return released

    def _clear_flags(self):
        for e in self.entries:
            e["token_live"] = False
            e["cancelled"] = False

    def _cleanup_stale(self, realm):
        self._release_live(realm)
        self._clear_flags()
        self.state = "Idle"

    def _release_blocked_tokens(self, realm):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self._cancel_token(realm, e["token"]):
                    released += 1
                e["token_live"] = False
                e["cancelled"] = True
        return released

    def _rollback_arm(self, realm):
        self._release_live(realm)
        self._clear_flags()
        self.state = "Idle"

    def arm(self, sched, realm):
        if not sched.is_live(self.owner):
            self._cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        if self.count == 0:
            raise AdapterError("Empty")
        if sched.waiter_count(self.wait_key) != 0:
            raise AdapterError("WrongOwner")
        self._clear_flags()
        ready_found = False
        ready_index = 0
        i = 0
        while i < self.count:
            try:
                outcome = realm.wait(self.actor, self.entries[i]["handle"], self.entries[i]["kind"])
            except bm.ModelError as exc:
                self._rollback_arm(realm)
                raise AdapterError(exc.kind)
            if outcome[0] == "Ready":
                ready_found = True
                ready_index = i
                i = self.count
            else:
                self.entries[i]["token"] = outcome[1]
                self.entries[i]["token_live"] = True
                i += 1
        if ready_found:
            self._release_live(realm)
            self.state = "Idle"
            return ("Ready", ready_index)
        try:
            blocked = sched.block_current(self.wait_key)
        except bm.ModelError as exc:
            self._rollback_arm(realm)
            raise AdapterError(exc.kind)
        if not same_task(blocked, self.owner):
            self._rollback_arm(realm)
            raise AdapterError("WrongOwner")
        self.state = "Blocked"
        return ("Blocked", None)

    def _scan(self, realm):
        ready_found = False
        ready_index = 0
        cancelled_found = False
        cancelled_index = 0
        i = 0
        while i < self.count:
            e = self.entries[i]
            if e["cancelled"]:
                if not cancelled_found:
                    cancelled_found, cancelled_index = True, i
            elif e["token_live"]:
                try:
                    status = realm.wait_status(self.actor, e["token"])
                except bm.ModelError as exc:
                    if exc.kind == "StaleWait":
                        self._cancel_token(realm, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found, cancelled_index = True, i
                    else:
                        self._release_blocked_tokens(realm)
                        raise AdapterError(exc.kind)
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found, ready_index = True, i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        self._cancel_token(realm, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found, cancelled_index = True, i
                    else:
                        self._release_blocked_tokens(realm)
                        raise AdapterError("InvalidWaitState")
            i += 1
        return ready_found, ready_index, cancelled_found, cancelled_index

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self._cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        if not self._owner_blocked(sched):
            self._cleanup_stale(realm)
            raise AdapterError("WakeupLost")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        if not ready_found and not cancelled_found:
            return ("NotReady", None)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError as exc:
            self._release_blocked_tokens(realm)
            raise AdapterError(exc.kind)
        if woken is None:
            if not sched.is_live(self.owner):
                self._cleanup_stale(realm)
                raise AdapterError("StaleOwner")
            if self._owner_blocked(sched):
                self._release_blocked_tokens(realm)
            else:
                self._cleanup_stale(realm)
            raise AdapterError("WakeupLost")
        if not same_task(woken, self.owner):
            self._release_blocked_tokens(realm)
            raise AdapterError("WrongOwner")
        self.state = "Woken"
        if ready_found:
            return ("Woken", ready_index)
        return ("WokenCancelled", cancelled_index)

    def resolve(self, sched, realm):
        if not sched.is_live(self.owner):
            self._cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Woken":
            raise AdapterError("NotWoken")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        self._release_live(realm)
        self._clear_flags()
        self.state = "Idle"
        if ready_found:
            return ("Winner", ready_index)
        if cancelled_found:
            return ("Cancelled", cancelled_index)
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
                self._release_blocked_tokens(realm)
                raise AdapterError(exc.kind)
            if woken is None:
                if self._owner_blocked(sched):
                    self._release_blocked_tokens(realm)
                else:
                    self._cleanup_stale(realm)
                raise AdapterError("WakeupLost")
            if not same_task(woken, self.owner):
                self._release_blocked_tokens(realm)
                raise AdapterError("WrongOwner")
            woke = True
        released = self._release_live(realm)
        self._clear_flags()
        self.state = "Idle"
        return {"cancelled_tokens": released, "woke": woke}


# --- trace helpers ----------------------------------------------------------

def actor_of(tid):
    return (tid[1] << 8) | (tid[0] + 1)


def sched_cfg(max_tasks):
    return {"max_tasks": max_tasks, "base_slice": 4, "wakeup_credit": 1,
            "starvation_threshold": 100}


def realm_cfg(max_waiters):
    return {"max_endpoints": 8, "max_handles": 32, "max_messages": 8,
            "max_waiters": max_waiters, "word_budget": 32, "max_queue_depth": 4,
            "max_message_words": 4}


def realm_waiting_tokens(realm):
    return {
        (i + 1, rec["generation"])
        for i, rec in enumerate(realm.waits)
        if rec["state"] == "Waiting"
    }


def task_state(sched, tid):
    try:
        st = sched.state_of(tid)
    except bm.ModelError:
        return None
    if isinstance(st, tuple):
        return {"state": st[0], "wait_key": st[1]}
    return {"state": st}


class Recorder:
    def __init__(self, name, max_tasks, max_waiters):
        self.name = name
        self.sched = bm.SchedulerModel(sched_cfg(max_tasks), parse_sched())
        self.realm = bm.IpcModel(realm_cfg(max_waiters), parse_ipc())
        self.steps = []
        self.external_live = set()
        self.failed = None

    def add_external_wait(self, actor, handle, kind="Receive", expect_error=None):
        try:
            outcome = self.realm.wait(actor, handle, kind)
            if expect_error:
                raise AssertionError(f"expected {expect_error}, got {outcome}")
            if outcome[0] != "Waiting":
                raise AssertionError(f"expected Waiting, got {outcome}")
            token = outcome[1]
            self.external_live.add(token)
            self.record("Realm.wait", "Waiting", waitset=None, link_names=("Realm.wait",))
            return token
        except bm.ModelError as exc:
            if expect_error and exc.kind == expect_error:
                self.record("Realm.wait", f"Err:{exc.kind}", waitset=None,
                            link_names=("Realm.wait",))
                return None
            raise

    def cancel_external(self, actor, token):
        self.realm.cancel_wait(actor, token)
        self.external_live.discard(token)
        self.record("Realm.cancel_wait", "Ok", waitset=None,
                    link_names=("Realm.cancel_wait",))

    def record(self, op, outcome, waitset, link_names=(), extra=None):
        step = {
            "seq": len(self.steps) + 1,
            "op": op,
            "outcome": outcome,
            "source_links": [],
            "scheduler": {
                "current": self.sched.current,
                "task_states": {
                    f"{i + 1}:{rec['generation']}": (
                        {"state": rec["state"][0], "wait_key": rec["state"][1]}
                        if isinstance(rec["state"], tuple)
                        else {"state": rec["state"]}
                    )
                    for i, rec in enumerate(self.sched.slots)
                    if rec["occupied"]
                },
            },
            "realm": self.realm.counts(),
            "invariants": {},
        }
        if waitset is not None:
            step["waitset"] = {
                "state": waitset.state,
                "live_token_count": waitset.live_token_count(),
                "entries": [
                    {"index": i, "token_live": e["token_live"],
                     "cancelled": e["cancelled"], "token": list(e["token"])}
                    for i, e in enumerate(waitset.entries[:waitset.count])
                ],
            }
            live_tokens = {
                e["token"] for e in waitset.entries if e["token_live"]
            }
            expected = live_tokens | self.external_live
            actual = realm_waiting_tokens(self.realm)
            if not actual <= expected:
                raise AssertionError(
                    f"untracked realm waiting tokens: extra={sorted(actual - expected)} "
                    f"expected={sorted(expected)} actual={sorted(actual)}"
                )
            step["invariants"]["token_conservation"] = True
            step["realm_waiting_tokens"] = [list(t) for t in sorted(actual)]
            for i, e in enumerate(waitset.entries[:waitset.count]):
                if e["token"] == (0, 0):
                    continue
                if not e["token_live"]:
                    try:
                        status = self.realm.wait_status(waitset.actor, e["token"])
                    except bm.ModelError as exc:
                        if exc.kind != "StaleWait":
                            raise AssertionError(f"unexpected stale error {exc.kind}")
                    else:
                        if status in ("Waiting", "Ready"):
                            raise AssertionError(
                                f"released waitset token still live at entry {i}: {status}"
                            )
            step["invariants"]["released_tokens_not_live"] = True
        if extra:
            for k, v in extra.items():
                if k.startswith("invariants."):
                    step["invariants"][k[len("invariants."):]] = v
                else:
                    step[k] = v
        if link_names:
            for target, fns, names in (
                (WAITSET, WAITSET_FNS, tuple(n for n in link_names if n in WAITSET_FNS)),
                (SCHED, SCHED_FNS, tuple(n for n in link_names if n in SCHED_FNS)),
                (IPC, IPC_FNS, tuple(n for n in link_names if n in IPC_FNS)),
            ):
                if names:
                    step["source_links"].append(link(target, fns, *names))
        self.steps.append(step)

    def do(self, op, waitset, fn, link_names):
        try:
            result = fn()
        except (AdapterError, bm.ModelError) as exc:
            self.record(op, f"Err:{getattr(exc, 'kind', exc)}", waitset,
                        ("Waitset." + op.split(".")[-1], *link_names))
            raise
        self.record(op, repr(result), waitset, ("Waitset." + op.split(".")[-1], *link_names))
        return result


def parse_sched():
    text = SCHED.read_text(encoding="utf-8")
    weights = [int(x) for x in re.findall(
        r"(\d+)u64", re.search(r"NICE_WEIGHTS: \[u64; 40\] = \[(.*?)\];", text, re.S).group(1))]
    return {"MAX_TASKS": 16, "NICE0_WEIGHT": 1024, "VR_SCALE": 1024,
            "NICE_WEIGHTS": weights}


def parse_ipc():
    return {"MAX_ENDPOINTS": 16, "MAX_HANDLES": 64, "MAX_MESSAGES": 32,
            "MAX_WAITERS": 32, "MAX_QUEUE_DEPTH": 8, "MAX_MESSAGE_WORDS": 4,
            "MAX_WORD_BUDGET": 128}


def setup_competing(rec, max_waiters):
    """Build owner a blocked on key K with older raw competitor b, realm ready."""
    s, r = rec.sched, rec.realm
    a = s.spawn(0)
    b = s.spawn(0)
    rec.record("Scheduler.spawn", repr((a, b)), None,
               ("Scheduler.spawn",), {"invariants.created": "a,b"})
    aa, ab = actor_of(a), actor_of(b)
    assert s.pick_next() == a
    e1 = r.create_endpoint(aa, 1)
    eb = r.create_endpoint(ab, 1)
    w = TraceWaitset(a, aa, 150, 1)
    w.add(s, e1[1], "Receive")
    rec.record("Waitset.arm.begin", "Idle->Blocked", w)
    assert rec.do("Waitset.arm", w, lambda: w.arm(s, r),
                  ("Scheduler.block_current", "Realm.wait")) == ("Blocked", None)
    assert s.pick_next() == b
    assert s.block_current(150) == b
    rec.record("Scheduler.block_current", repr(b), w, ("Scheduler.block_current",),
               {"invariants.competitor_blocked": True})
    assert s.wake_one(150) == a
    rec.record("Scheduler.wake_one", repr(a), w, ("Scheduler.wake_one",),
               {"invariants.owner_externally_woken": True})
    assert s.pick_next() == a
    assert s.block_current(150) == a
    rec.record("Scheduler.block_current", repr(a), w, ("Scheduler.block_current",),
               {"invariants.competitor_older": True})
    assert s.waiter_count(150) == 2
    p = s.spawn(0)
    ap = actor_of(p)
    send_p = r.grant(aa, e1[1], ap, {"Send"})
    assert s.pick_next() == p
    r.send(ap, send_p, (0x22,), 1)
    rec.record("Realm.send", "Ok", w, ("Realm.send",),
               {"invariants.competitor_setup": True})
    return a, b, p, aa, ab, e1, eb, w


def scenario_failed_notify_reuse():
    rec = Recorder("failed_notify_wrong_owner_slot_reuse", 3, 4)
    s, r = rec.sched, rec.realm
    a, b, p, aa, ab, e1, eb, w = setup_competing(rec, 4)
    try:
        rec.do("Waitset.notify", w, lambda: w.notify(s, r),
               ("Realm.wait_status", "Realm.cancel_wait", "Scheduler.wake_one",
                "release_blocked_tokens"))
        raise AssertionError("expected WrongOwner")
    except AdapterError as exc:
        assert exc.kind == "WrongOwner", exc.kind
    assert w.state == "Blocked" and w.live_token_count() == 0
    assert s.state_of(a) == ("Blocked", 150)
    assert s.state_of(b) == "Runnable"
    assert r.counts()["waiters"] == 0
    rec.record("invariant.after_failed_notify", "Blocked retained, tokens 0", w,
               ("release_blocked_tokens",),
               {"invariants.failed_notify": {
                   "state": w.state, "live_tokens": w.live_token_count(),
                   "owner": task_state(s, a), "competitor": task_state(s, b),
                   "realm_waiters": r.counts()["waiters"]}})
    reused = rec.add_external_wait(ab, eb[1])
    assert reused is not None and r.wait_status(ab, reused) == "Waiting"
    rec.record("invariant.slot_reused", "new waiter Waiting", w, ("Realm.wait",),
               {"invariants.reused_token": list(reused)})
    out = rec.do("Waitset.notify", w, lambda: w.notify(s, r),
                 ("owner_blocked_on_key", "Scheduler.wake_one", "release_blocked_tokens"))
    assert out == ("WokenCancelled", 0), out
    assert w.state == "Woken" and s.state_of(a) == "Runnable"
    assert r.wait_status(ab, reused) == "Waiting"
    s.cancel(b)
    rec.record("Scheduler.cancel", repr(b), w, ("Scheduler.cancel",))
    s.yield_current()
    assert s.pick_next() == a
    out = rec.do("Waitset.resolve", w, lambda: w.resolve(s, r),
                 ("Realm.wait_status", "Realm.cancel_wait", "release_live_tokens"))
    assert out[0] == "Cancelled" and out[1] == 0, out
    assert w.state == "Idle" and w.live_token_count() == 0
    assert r.wait_status(ab, reused) == "Waiting"
    rec.cancel_external(ab, reused)
    msg = r.receive(aa, e1[1])
    assert msg["payload"][0][0] == 0x22
    rec.record("Realm.receive", "0x22", w, ("Realm.receive",))
    assert s.exit_current() == a
    assert s.pick_next() == p
    assert s.exit_current() == p
    assert s.audit_ok() and r.audit() == 0
    rec.record("audit", "PASS", w, (), {"invariants.final": True})
    return rec


def scenario_failed_cancel_exhaustion():
    rec = Recorder("failed_cancel_wrong_owner_exhaustion_reclaim", 3, 1)
    s, r = rec.sched, rec.realm
    a, b, p, aa, ab, e1, eb, w = setup_competing(rec, 1)
    # producer p is running; cancel does not need current but retain serialized state
    rec.add_external_wait(ab, eb[1], expect_error="WaitLimit")
    assert r.counts()["waiters"] == 1 and w.live_token_count() == 1
    try:
        rec.do("Waitset.cancel", w, lambda: w.cancel(s, r),
               ("Scheduler.wake_one", "release_blocked_tokens"))
        raise AssertionError("expected WrongOwner")
    except AdapterError as exc:
        assert exc.kind == "WrongOwner", exc.kind
    assert w.state == "Blocked" and w.live_token_count() == 0
    assert r.counts()["waiters"] == 0 and s.state_of(a) == ("Blocked", 150)
    rec.record("invariant.after_failed_cancel", "slot reclaimed", w,
               ("release_blocked_tokens",),
               {"invariants.failed_cancel": {
                   "state": w.state, "live_tokens": w.live_token_count(),
                   "owner": task_state(s, a), "competitor": task_state(s, b),
                   "realm_waiters": r.counts()["waiters"]}})
    reused = rec.add_external_wait(ab, eb[1])
    assert reused is not None and r.counts()["waiters"] == 1
    rep = rec.do("Waitset.cancel", w, lambda: w.cancel(s, r),
                 ("owner_blocked_on_key", "Scheduler.wake_one", "release_live_tokens"))
    assert rep == {"cancelled_tokens": 0, "woke": True}, rep
    assert w.state == "Idle" and w.live_token_count() == 0
    assert s.state_of(a) == "Runnable" and s.waiter_count(150) == 0
    assert r.wait_status(ab, reused) == "Waiting"
    rec.cancel_external(ab, reused)
    s.cancel(b)
    assert s.yield_current() == p
    assert s.pick_next() == a
    assert s.exit_current() == a
    assert s.pick_next() == p
    assert s.exit_current() == p
    assert s.active_count() == 0 and s.audit_ok() and r.audit() == 0
    rec.record("audit", "PASS", w, (), {"invariants.final": True})
    return rec


def scenario_stale_token_reuse():
    rec = Recorder("closed_endpoint_cancelled_token_slot_reuse", 2, 4)
    s, r = rec.sched, rec.realm
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = actor_of(a), actor_of(b)
    assert s.pick_next() == a
    e1 = r.create_endpoint(aa, 1)
    e2 = r.create_endpoint(ab, 1)
    w = TraceWaitset(a, aa, 160, 1)
    w.add(s, e1[1], "Receive")
    assert rec.do("Waitset.arm", w, lambda: w.arm(s, r),
                  ("Scheduler.block_current", "Realm.wait")) == ("Blocked", None)
    closed = r.close_endpoint(aa, e1[1])
    assert closed["cancelled_waits"] == 1
    rec.record("Realm.close_endpoint", "cancelled_waits=1", w,
               ("Realm.close_endpoint", "cancel_dead_waits"),
               {"invariants.unobserved_cancel": True})
    reused = rec.add_external_wait(ab, e2[1])
    assert reused is not None and r.wait_status(ab, reused) == "Waiting"
    rec.record("invariant.slot_reused", "new generation Waiting", w,
               ("Realm.wait", "find_reusable_wait"),
               {"invariants.reused_token": list(reused)})
    out = rec.do("Waitset.notify", w, lambda: w.notify(s, r),
                 ("Realm.wait_status", "Realm.cancel_wait", "Scheduler.wake_one"))
    assert out == ("WokenCancelled", 0), out
    assert w.state == "Woken" and r.wait_status(ab, reused) == "Waiting"
    s.cancel(b)
    assert s.pick_next() == a
    out = rec.do("Waitset.resolve", w, lambda: w.resolve(s, r),
                 ("Realm.wait_status", "Realm.cancel_wait"))
    assert out[0] == "Cancelled" and out[1] == 0, out
    assert w.state == "Idle" and r.wait_status(ab, reused) == "Waiting"
    rec.cancel_external(ab, reused)
    assert s.exit_current() == a
    assert s.active_count() == 0 and s.audit_ok() and r.audit() == 0
    rec.record("audit", "PASS", w, (), {"invariants.final": True})
    return rec


def scenario_terminal_scheduler_exhaustion():
    rec = Recorder("terminal_scheduler_order_exhaustion", 2, 2)
    s, r = rec.sched, rec.realm
    a = s.spawn(0)
    b = s.spawn(0)
    aa, ab = actor_of(a), actor_of(b)
    assert s.pick_next() == a
    e1 = r.create_endpoint(aa, 1)
    eb = r.create_endpoint(ab, 1)
    send_b = r.grant(aa, e1[1], ab, {"Send"})
    w = TraceWaitset(a, aa, 170, 1)
    w.add(s, e1[1], "Receive")
    assert rec.do("Waitset.arm", w, lambda: w.arm(s, r),
                  ("Scheduler.block_current", "Realm.wait")) == ("Blocked", None)
    assert s.pick_next() == b
    r.send(ab, send_b, (0x33,), 1)
    rec.record("Realm.send", "Ok", w, ("Realm.send",))
    s.next_order = U64_MAX  # real terminal state: order_can_advance(1) is false
    rec.record("fixture.scheduler_exhausted", "next_order=U64_MAX", w,
               ("order_can_advance",),
               {"exhaustion": {"next_order": U64_MAX,
                               "blocked": task_state(s, a),
                               "realm_waiters": r.counts()["waiters"]}})
    for op in ("notify", "cancel"):
        try:
            rec.do("Waitset." + op, w, lambda op=op: getattr(w, op)(s, r),
                   ("Scheduler.wake_one", "release_blocked_tokens"))
            raise AssertionError(f"expected CounterOverflow in {op}")
        except AdapterError as exc:
            assert exc.kind == "CounterOverflow", exc.kind
        assert w.state == "Blocked" and w.live_token_count() == 0
        assert r.counts()["waiters"] == 0
        assert s.state_of(a) == ("Blocked", 170)
        rec.record("invariant.terminal_exhaustion", f"{op} still blocked", w,
                   ("release_blocked_tokens", "order_can_advance"),
                   {"invariants.terminal_no_leak": {
                       "op": op, "state": w.state, "live_tokens": w.live_token_count(),
                       "owner": task_state(s, a), "realm_waiters": r.counts()["waiters"],
                       "cause": "Scheduler CounterOverflow/order exhaustion is terminal; "
                                "no public scheduler API advances next_order backwards"}})
    assert s.audit_ok() and r.audit() == 0
    rec.record("audit", "PASS", w, (), {"invariants.final": True})
    return rec


SCENARIOS = [
    ("failed_notify_wrong_owner_slot_reuse", scenario_failed_notify_reuse),
    ("failed_cancel_wrong_owner_exhaustion_reclaim", scenario_failed_cancel_exhaustion),
    ("closed_endpoint_cancelled_token_slot_reuse", scenario_stale_token_reuse),
    ("terminal_scheduler_order_exhaustion", scenario_terminal_scheduler_exhaustion),
]


def inside_lane(path: Path) -> Path:
    lane = LANE.resolve()
    resolved = path.resolve(strict=False)
    if resolved != lane and lane not in resolved.parents:
        raise SystemExit(f"refusing write outside lane: {path}")
    return resolved


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=str(TRACES))
    args = parser.parse_args()
    out_dir = inside_lane(Path(args.out_dir))
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema": 1,
        "type": "team_waitset_ready_source_linked_traces",
        "status": "PASS",
        "scope": "lightweight source-linked traces over published scheduler/IPC model; "
                 "not Blood execution; native regressions staged in waitset_tests.blood",
        "sources": {
            "waitset.blood": sha(WAITSET),
            "components/scheduler/scheduler.blood": sha(SCHED),
            "components/ipc/ipc.blood": sha(IPC),
            "boot/task-guest-v1/tools/blood_model.py": sha(PUBLISHED / "blood_model.py"),
        },
        "source_functions": {
            "waitset": WAITSET_FNS, "scheduler": SCHED_FNS, "ipc": IPC_FNS,
        },
        "traces": [],
        "findings": [
            "failed notify/cancel with public WrongOwner releases realm tokens and retains "
            "Blocked + owner wake obligation; retry notify/cancel wakes owner and preserves "
            "reused waiter tokens",
            "realm waiter slot reuse under exhaustion/cancellation does not let old cancelled "
            "waitset tokens cancel or leak new generation waiters",
            "real Scheduler CounterOverflow is terminal for wake operations; retry cannot wake "
            "the owner, but waitset leaves no live tokens and retains the blocked obligation",
        ],
        "non_claims": [
            "no Blood compiler/check/lint/VM/native execution in this pass",
            "not QEMU, booted-OS, kernel enforcement, concurrency, security, or release evidence",
            "lightweight mirror is not a substitute for staged native Blood regressions",
        ],
    }
    for name, fn in SCENARIOS:
        rec = fn()
        trace = {
            "name": name,
            "steps": rec.steps,
            "step_count": len(rec.steps),
            "status": "PASS",
        }
        path = out_dir / f"{name}.json"
        path.write_text(json.dumps(trace, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary["traces"].append({
            "name": name, "status": "PASS", "step_count": len(rec.steps),
            "file": path.relative_to(LANE).as_posix(),
            "sha256": sha(path),
        })
    (EVIDENCE / "source_traces.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"source traces: PASS traces={len(summary['traces'])}")
    for t in summary["traces"]:
        print(f"  {t['name']} steps={t['step_count']} sha={t['sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
