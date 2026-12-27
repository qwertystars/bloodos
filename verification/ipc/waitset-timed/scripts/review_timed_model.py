#!/usr/bin/env python3
"""Independent host models and traces for the timed-waitset candidate.

Uses the actual published corrected scheduler models
(`runtime_source_model.py` fixed source model and `runtime_reference_model.py`
independent transactional reference) plus the published boot IPC reference
model (`ipc_reference_model.py` = boot/task-guest-v1/tools/blood_model.py).
No Blood compiler/runtime, QEMU, scope, or target-lane write is involved.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
VENDOR = LANE / "vendor"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402
ROOT = tc.ROOT
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))
import runtime_source_model as src  # noqa: E402
import runtime_reference_model as ref  # noqa: E402
import ipc_reference_model as im  # noqa: E402

U64_MAX = (1 << 64) - 1
MAX_WAITS = 8
BACKENDS = {
    "runtime_source_fixed": src,
    "runtime_reference_independent": ref,
}
BACKEND_ERRORS = (src.SrcError, ref.RefError)


class ReviewError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def err_kind(exc: Exception) -> str:
    return getattr(exc, "kind", exc.__class__.__name__)


def sched_cfg(max_tasks=2, max_deadlines=8, base_slice=100, wakeup_credit=1,
              starvation_threshold=1000, ns_per_tick=1):
    return {
        "max_tasks": max_tasks,
        "base_slice": base_slice,
        "wakeup_credit": wakeup_credit,
        "starvation_threshold": starvation_threshold,
        "max_deadlines": max_deadlines,
        "ns_per_tick": ns_per_tick,
    }


def realm_cfg(max_waiters=4, max_endpoints=8, max_handles=32, max_messages=8,
              word_budget=32, max_queue_depth=4, max_message_words=4):
    return {
        "max_endpoints": max_endpoints,
        "max_handles": max_handles,
        "max_messages": max_messages,
        "max_waiters": max_waiters,
        "word_budget": word_budget,
        "max_queue_depth": max_queue_depth,
        "max_message_words": max_message_words,
    }


def ipc_constants() -> dict:
    path = ROOT / "components" / "ipc" / "ipc.blood"
    if not path.is_file():
        raise SystemExit("missing published ipc.blood")
    return im.parse_ipc_source(path)


CONSTANTS = None


def constants() -> dict:
    global CONSTANTS
    if CONSTANTS is None:
        CONSTANTS = ipc_constants()
    return CONSTANTS


def actor_of(tid):
    return im.actor_of((tid["slot"], tid["generation"]))


def same_task(a, b) -> bool:
    return a is not None and b is not None and a["slot"] == b["slot"] and a["generation"] == b["generation"]


def same_deadline(a, b) -> bool:
    return a is not None and b is not None and a["slot"] == b["slot"] and a["generation"] == b["generation"]


def task_state_str(s, tid):
    return s.task_state(tid)


def blocked_key(s, tid):
    if not s.is_live(tid):
        return None
    rec = s.slots[tid["slot"]]
    if hasattr(rec, "state"):
        return rec.wait_key if rec.state == "Blocked" else None
    return rec["wait_key"] if rec["state"] == "Blocked" else None


def pick_one(s):
    tid = s.pick_next()
    if tid is None:
        raise ReviewError("NoRunningTask")
    return tid


def make_scheduler(backend: str, cfg=None):
    mod = BACKENDS[backend]
    if backend == "runtime_source_fixed":
        return mod.Scheduler(dict(cfg or sched_cfg()), tick_mode="fixed")
    return mod.Scheduler(dict(cfg or sched_cfg()))


def make_realm(cfg=None):
    return im.IpcModel(dict(cfg or realm_cfg()), constants())


def send_grant(r, owner_actor, root_handle, holder_actor):
    return r.grant(owner_actor, root_handle, holder_actor, {"Send"})


def _empty_entry():
    return {
        "present": False,
        "handle": None,
        "kind": "Receive",
        "token": None,
        "token_live": False,
        "cancelled": False,
    }


class TimedWaitset:
    """Review transliteration of corrected waitset_deadlines.blood semantics."""

    def __init__(self, owner, actor, wait_key, capacity):
        if not (1 <= capacity <= MAX_WAITS and owner["slot"] < src.MAX_TASKS
                and owner["generation"] != 0 and actor != 0):
            raise ReviewError("InvalidConfig")
        self.owner = dict(owner)
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"
        self.has_deadline = False
        self.deadline = None
        self.deadline_ns = 0

    @property
    def deadline_time(self):
        return self.deadline_ns

    def live_token_count(self):
        return sum(1 for e in self.entries if e["token_live"])

    def entry(self, index):
        if index >= self.count or index >= MAX_WAITS:
            return None
        return dict(self.entries[index])

    def snapshot(self):
        return {
            "state": self.state,
            "has_deadline": self.has_deadline,
            "deadline": _deadline_dict(self.deadline),
            "deadline_time": self.deadline_ns,
            "live_tokens": self.live_token_count(),
            "entries": [
                {"token_live": e["token_live"], "cancelled": e["cancelled"]}
                for e in self.entries[:self.count]
            ],
        }

    def _owner_blocked_on_key(self, s):
        return blocked_key(s, self.owner) == self.wait_key

    def _observe_timeout(self, s):
        if not self.has_deadline:
            return False
        if s.deadline(self.deadline) is not None:
            return False
        return s.now_ns() >= self.deadline_ns

    def _clear_deadline(self):
        self.has_deadline = False
        self.deadline = None
        self.deadline_ns = 0

    def _cancel_token(self, r, token):
        try:
            r.cancel_wait(self.actor, token)
            return True
        except im.ModelError:
            return False

    def _release_live_tokens(self, r):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self._cancel_token(r, e["token"]):
                    released += 1
                e["token_live"] = False
        return released

    def _clear_flags(self):
        for e in self.entries:
            e["token_live"] = False
            e["cancelled"] = False

    def _cleanup_stale(self, r):
        self._release_live_tokens(r)
        self._clear_flags()
        self._clear_deadline()
        self.state = "Idle"

    def _release_blocked_tokens(self, r):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self._cancel_token(r, e["token"]):
                    released += 1
                e["token_live"] = False
                e["cancelled"] = True
        return released

    def _rollback_arm(self, r):
        self._release_live_tokens(r)
        self._clear_flags()
        self._clear_deadline()
        self.state = "Idle"

    def add(self, s, handle, kind):
        if not s.is_live(self.owner):
            raise ReviewError("StaleOwner")
        if self.state != "Idle":
            raise ReviewError("Busy")
        if self.count >= self.capacity or self.count >= MAX_WAITS:
            raise ReviewError("CapacityExhausted")
        self.entries[self.count] = {
            "present": True,
            "handle": handle,
            "kind": kind,
            "token": None,
            "token_live": False,
            "cancelled": False,
        }
        self.count += 1

    def init(self, owner, actor, wait_key, capacity):
        if self.state != "Idle":
            raise ReviewError("Busy")
        if not (1 <= capacity <= MAX_WAITS and owner["slot"] < src.MAX_TASKS
                and owner["generation"] != 0 and actor != 0):
            raise ReviewError("InvalidConfig")
        if self.live_token_count() != 0 or self.has_deadline:
            raise ReviewError("Busy")
        self.owner = dict(owner)
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.count = 0
        self.state = "Idle"
        self._clear_deadline()
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]

    def clear(self, s):
        if not s.is_live(self.owner):
            raise ReviewError("StaleOwner")
        if self.state != "Idle":
            raise ReviewError("Busy")
        if self.live_token_count() != 0 or self.has_deadline:
            raise ReviewError("Busy")
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0

    def arm(self, s, r, timeout_ns):
        if not s.is_live(self.owner):
            self._cleanup_stale(r)
            raise ReviewError("StaleOwner")
        if self.state != "Idle":
            raise ReviewError("Busy")
        cur = s.current_id()
        if cur is None or not same_task(cur, self.owner):
            raise ReviewError("NotRunning")
        if self.count == 0:
            raise ReviewError("Empty")
        if s.waiter_count(self.wait_key) != 0:
            raise ReviewError("WrongOwner")
        now_ns = s.now_ns()
        if timeout_ns > U64_MAX - now_ns:
            raise ReviewError("DeadlineOverflow")
        deadline_ns = now_ns + timeout_ns
        self._clear_flags()
        self._clear_deadline()
        ready_found = False
        ready_index = 0
        i = 0
        while i < self.count:
            try:
                outcome = r.wait(self.actor, self.entries[i]["handle"], self.entries[i]["kind"])
            except im.ModelError as exc:
                self._rollback_arm(r)
                raise ReviewError(err_kind(exc)) from None
            if outcome[0] == "Ready":
                ready_found = True
                ready_index = i
                break
            token = outcome[1]
            self.entries[i]["token"] = token
            self.entries[i]["token_live"] = True
            i += 1
        if ready_found:
            self._release_live_tokens(r)
            self._clear_flags()
            self._clear_deadline()
            self.state = "Idle"
            return ("Ready", ready_index)
        try:
            blocked = s.block_current_until(self.wait_key, deadline_ns)
        except BACKEND_ERRORS as exc:
            self._rollback_arm(r)
            raise ReviewError(err_kind(exc)) from None
        if not same_task(blocked, self.owner):
            self._rollback_arm(r)
            raise ReviewError("WrongOwner")
        held = s.task_deadline(self.owner)
        if held is not None:
            self.has_deadline = True
            self.deadline = dict(held)
            self.deadline_ns = deadline_ns
            self.state = "Blocked"
            return ("Blocked", None)
        try:
            s.wake_one(self.wait_key)
        except BACKEND_ERRORS:
            pass
        self._rollback_arm(r)
        raise ReviewError("WakeupLost")

    def _scan(self, s, r):
        ready_found = False
        ready_index = 0
        cancelled_found = False
        cancelled_index = 0
        for i in range(self.count):
            e = self.entries[i]
            if e["cancelled"]:
                if not cancelled_found:
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = r.wait_status(self.actor, e["token"])
                except im.ModelError as exc:
                    if err_kind(exc) == "StaleWait":
                        self._cancel_token(r, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self._release_blocked_tokens(r)
                        raise ReviewError(err_kind(exc)) from None
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found = True
                            ready_index = i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        self._cancel_token(r, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self._release_blocked_tokens(r)
                        raise ReviewError("InvalidWaitState")
        return ready_found, ready_index, cancelled_found, cancelled_index

    def notify(self, s, r):
        if not s.is_live(self.owner):
            self._cleanup_stale(r)
            raise ReviewError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        if self.state == "TimedOut":
            return ("TimedOut", None)
        if not self._owner_blocked_on_key(s):
            if self._observe_timeout(s):
                self.state = "TimedOut"
                return ("TimedOut", None)
            self._cleanup_stale(r)
            raise ReviewError("WakeupLost")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(s, r)
        if not ready_found and not cancelled_found:
            return ("NotReady", None)
        try:
            woken = s.wake_one(self.wait_key)
        except BACKEND_ERRORS as exc:
            self._release_blocked_tokens(r)
            raise ReviewError(err_kind(exc)) from None
        if woken is not None:
            if not same_task(woken, self.owner):
                self._release_blocked_tokens(r)
                raise ReviewError("WrongOwner")
            self._clear_deadline()
            self.state = "Woken"
            if ready_found:
                return ("Woken", ready_index)
            return ("WokenCancelled", cancelled_index)
        if not s.is_live(self.owner):
            self._cleanup_stale(r)
            raise ReviewError("StaleOwner")
        if self._owner_blocked_on_key(s):
            self._release_blocked_tokens(r)
        else:
            self._cleanup_stale(r)
        raise ReviewError("WakeupLost")

    def resolve(self, s, r):
        if not s.is_live(self.owner):
            self._cleanup_stale(r)
            raise ReviewError("StaleOwner")
        if self.state == "Idle":
            raise ReviewError("NotWoken")
        if self.state == "Blocked":
            if self._owner_blocked_on_key(s):
                raise ReviewError("NotWoken")
            if self._observe_timeout(s):
                self.state = "TimedOut"
            else:
                self._cleanup_stale(r)
                raise ReviewError("WakeupLost")
        cur = s.current_id()
        if cur is None or not same_task(cur, self.owner):
            raise ReviewError("NotRunning")
        if self.state == "TimedOut":
            self._release_live_tokens(r)
            self._clear_flags()
            self._clear_deadline()
            self.state = "Idle"
            return ("Timeout", None)
        ready_found = False
        ready_index = 0
        cancelled_found = False
        cancelled_index = 0
        for i in range(self.count):
            e = self.entries[i]
            if e["cancelled"]:
                if not cancelled_found:
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = r.wait_status(self.actor, e["token"])
                except im.ModelError as exc:
                    if err_kind(exc) == "StaleWait":
                        self._cancel_token(r, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self._cleanup_stale(r)
                        raise ReviewError(err_kind(exc)) from None
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found = True
                            ready_index = i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        self._cancel_token(r, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self._cleanup_stale(r)
                        raise ReviewError("InvalidWaitState")
        self._release_live_tokens(r)
        self._clear_flags()
        self._clear_deadline()
        self.state = "Idle"
        if ready_found:
            return ("Winner", ready_index)
        if cancelled_found:
            return ("Cancelled", cancelled_index)
        return ("Retry", None)

    def cancel(self, s, r):
        should_wake = False
        if s.is_live(self.owner) and self.state == "Blocked":
            if self._owner_blocked_on_key(s):
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = s.wake_one(self.wait_key)
            except BACKEND_ERRORS as exc:
                self._release_blocked_tokens(r)
                raise ReviewError(err_kind(exc)) from None
            if woken is not None:
                if same_task(woken, self.owner):
                    woke = True
                else:
                    self._release_blocked_tokens(r)
                    raise ReviewError("WrongOwner")
            else:
                if self._owner_blocked_on_key(s):
                    self._release_blocked_tokens(r)
                else:
                    self._cleanup_stale(r)
                raise ReviewError("WakeupLost")
        released = self._release_live_tokens(r)
        self._clear_flags()
        self._clear_deadline()
        self.state = "Idle"
        return {"cancelled_tokens": released, "woke": woke}


def _deadline_dict(d):
    if d is None:
        return None
    return {"slot": d["slot"], "generation": d["generation"]}


def snapshot(s, r, w=None):
    states = {}
    for i in range(s.config["max_tasks"]):
        rec = s.slots[i]
        if hasattr(rec, "occupied"):
            if rec.occupied:
                tid = {"slot": i, "generation": rec.generation}
                states[str(i)] = {
                    "state": rec.state,
                    "wait_key": getattr(rec, "wait_key", None),
                    "has_deadline": getattr(rec, "deadline", None) is not None,
                    "handle": tid,
                }
        else:
            if rec["occupied"]:
                tid = {"slot": i, "generation": rec["generation"]}
                states[str(i)] = {
                    "state": rec["state"],
                    "wait_key": rec.get("wait_key"),
                    "has_deadline": rec.get("deadline") is not None,
                    "handle": tid,
                }
    out = {
        "scheduler": {
            "now_ns": s.now_ns(),
            "now_ticks": s.now(),
            "current": s.current_id(),
            "active": s.active_count(),
            "deadline_count": s.deadline_count(),
            "states": states,
            "audit_ok": s.audit_ok(),
        },
        "realm": dict(r.counts()),
        "realm_audit": r.audit(),
    }
    if w is not None:
        out["waitset"] = w.snapshot()
    return out
