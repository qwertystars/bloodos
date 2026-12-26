#!/usr/bin/env python3
"""Independent lightweight models for the team-waitset review.

Reads the published `boot/task-guest-v1/tools/blood_model.py` reference model
(read-only) for the actual scheduler/IPC semantics, with one local fidelity
correction for out-of-config task slots.  Implements:

- ActualWaitset: mechanical model of the current team-waitset/waitset.blood.
- FixedWaitset: model of the isolated fix in fixes/waitset.blood.
- OracleWaitset: independent specification oracle for the documented contract.
- FaultScheduler: deterministic fault-injection wrapper around the real model.

No Blood compiler, VM, QEMU, scope, external scratch, Git write, or delegation.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
PUBLISHED_TOOLS = ROOT / "boot/task-guest-v1/tools"
if str(PUBLISHED_TOOLS) not in sys.path:
    sys.path.insert(0, str(PUBLISHED_TOOLS))
import blood_model as bm  # noqa: E402  (read-only published reference model)

MAX_WAITS = 8
MAX_TASKS = 16


class AdapterError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class RealSchedulerModel(bm.SchedulerModel):
    """Published SchedulerModel with the actual 16-slot stale-handle bound.

    The published model already allocates MAX_TASKS slots; this subclass makes
    the slot bound explicit and keeps the same stale-handle behavior as the
    actual `scheduler.blood` table.
    """

    def _require_live(self, tid):
        slot, gen = tid
        if slot < 0 or slot >= self.const["MAX_TASKS"] or slot >= len(self.slots):
            raise bm.ModelError("StaleHandle")
        rec = self.slots[slot]
        if not rec["occupied"] or rec["generation"] != gen:
            raise bm.ModelError("StaleHandle")
        return slot


def task_state(sched, tid):
    try:
        return sched.state_of(tid)
    except bm.ModelError:
        return None


def _empty_entry():
    return {
        "present": False,
        "handle": (0, 0),
        "kind": "Receive",
        "token": (0, 0),
        "token_live": False,
        "cancelled": False,
    }


def _valid_config(owner, actor, capacity):
    return (
        1 <= capacity <= MAX_WAITS
        and owner is not None
        and 0 <= owner[0] < MAX_TASKS
        and owner[1] != 0
        and actor != 0
    )


class BaseWaitset:
    """Shared storage/helpers; subclasses implement the lifecycle methods."""

    def __init__(self, owner, actor, wait_key, capacity):
        if not _valid_config(owner, actor, capacity):
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    @classmethod
    def new(cls, owner, actor, wait_key, capacity):
        return cls(owner, actor, wait_key, capacity)

    def init(self, owner, actor, wait_key, capacity):
        if not _valid_config(owner, actor, capacity):
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    def live_token_count(self):
        return sum(1 for e in self.entries if e["token_live"])

    def entry(self, index):
        if index >= self.count or index >= MAX_WAITS:
            return None
        e = self.entries[index]
        return {
            "present": e["present"],
            "handle": e["handle"],
            "kind": e["kind"],
            "token_live": e["token_live"],
            "cancelled": e["cancelled"],
        }

    def clear_flags(self):
        for e in self.entries:
            e["token_live"] = False
            e["cancelled"] = False

    def cancel_token(self, realm, token):
        try:
            realm.cancel_wait(self.actor, token)
            return True
        except bm.ModelError:
            return False

    def release_live_tokens(self, realm):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self.cancel_token(realm, e["token"]):
                    released += 1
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
            "present": True,
            "handle": handle,
            "kind": kind,
            "token": (0, 0),
            "token_live": False,
            "cancelled": False,
        }
        self.count += 1

    def clear(self, sched):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0


class ActualWaitset(BaseWaitset):
    """Mechanical model of current team-waitset/waitset.blood."""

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
            except bm.ModelError:
                self.rollback_arm(realm)
                raise
            if outcome[0] == "Ready":
                ready_found = True
                ready_index = i
                i = self.count
            else:
                self.entries[i]["token"] = outcome[1]
                self.entries[i]["token_live"] = True
                i += 1
        if ready_found:
            self.release_live_tokens(realm)
            self.state = "Idle"
            return ("Ready", ready_index)
        try:
            blocked = sched.block_current(self.wait_key)
        except bm.ModelError:
            self.rollback_arm(realm)
            raise
        if blocked != self.owner:
            self.rollback_arm(realm)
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
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = realm.wait_status(self.actor, e["token"])
                except bm.ModelError as exc:
                    if exc.kind == "StaleWait":
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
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
        return ready_found, ready_index, cancelled_found, cancelled_index

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        if not ready_found and not cancelled_found:
            return ("NotReady", None)
        if not ready_found and cancelled_found:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                raise
            if woken is None:
                if not sched.is_live(self.owner):
                    self.cleanup_stale(realm)
                    raise AdapterError("StaleOwner")
                self.cleanup_stale(realm)
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                raise AdapterError("WrongOwner")
            self.state = "Woken"
            return ("WokenCancelled", cancelled_index)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError:
            raise
        if woken is None:
            if not sched.is_live(self.owner):
                self.cleanup_stale(realm)
                raise AdapterError("StaleOwner")
            self.cleanup_stale(realm)
            raise AdapterError("WakeupLost")
        if woken != self.owner:
            raise AdapterError("WrongOwner")
        self.state = "Woken"
        return ("Woken", ready_index)

    def resolve(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Woken":
            raise AdapterError("NotWoken")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        if ready_found:
            return ("Winner", ready_index)
        if cancelled_found:
            return ("Cancelled", cancelled_index)
        return ("Retry", None)

    def cancel(self, sched, realm):
        should_wake = False
        if sched.is_live(self.owner) and self.state == "Blocked":
            st = task_state(sched, self.owner)
            if isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key:
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                raise
            if woken is None:
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                raise AdapterError("WrongOwner")
            woke = True
        released = self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        return {"cancelled_tokens": released, "woke": woke}


class FixedWaitset(ActualWaitset):
    """Model of the isolated fix in fixes/waitset.blood."""

    def init(self, owner, actor, wait_key, capacity):
        if self.state != "Idle":
            raise AdapterError("Busy")
        super().init(owner, actor, wait_key, capacity)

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
        if sched.waiter_count(self.wait_key) != 0:
            raise AdapterError("WrongOwner")
        self.clear_flags()
        ready_found = False
        ready_index = 0
        i = 0
        while i < self.count:
            try:
                outcome = realm.wait(self.actor, self.entries[i]["handle"], self.entries[i]["kind"])
            except bm.ModelError:
                self.rollback_arm(realm)
                raise
            if outcome[0] == "Ready":
                ready_found = True
                ready_index = i
                i = self.count
            else:
                self.entries[i]["token"] = outcome[1]
                self.entries[i]["token_live"] = True
                i += 1
        if ready_found:
            self.release_live_tokens(realm)
            self.state = "Idle"
            return ("Ready", ready_index)
        try:
            blocked = sched.block_current(self.wait_key)
        except bm.ModelError:
            self.rollback_arm(realm)
            raise
        if blocked != self.owner:
            self.rollback_arm(realm)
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
                    cancelled_found = True
                    cancelled_index = i
            elif e["token_live"]:
                try:
                    status = realm.wait_status(self.actor, e["token"])
                except bm.ModelError as exc:
                    if exc.kind == "StaleWait":
                        self.cancel_token(realm, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        raise
                else:
                    if status == "Ready":
                        if not ready_found:
                            ready_found = True
                            ready_index = i
                    elif status == "Waiting":
                        pass
                    elif status in ("Cancelled", "Stale"):
                        self.cancel_token(realm, e["token"])
                        e["token_live"] = False
                        e["cancelled"] = True
                        if not cancelled_found:
                            cancelled_found = True
                            cancelled_index = i
                    else:
                        self.cleanup_stale(realm)
                        raise AdapterError("InvalidWaitState")
            i += 1
        return ready_found, ready_index, cancelled_found, cancelled_index

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        st = task_state(sched, self.owner)
        if not (isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key):
            self.cleanup_stale(realm)
            raise AdapterError("WakeupLost")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        if not ready_found and not cancelled_found:
            return ("NotReady", None)
        if not ready_found and cancelled_found:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                self.cleanup_stale(realm)
                raise
            if woken is None:
                if not sched.is_live(self.owner):
                    self.cleanup_stale(realm)
                    raise AdapterError("StaleOwner")
                self.cleanup_stale(realm)
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                self.cleanup_stale(realm)
                raise AdapterError("WrongOwner")
            self.state = "Woken"
            return ("WokenCancelled", cancelled_index)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError:
            self.cleanup_stale(realm)
            raise
        if woken is None:
            if not sched.is_live(self.owner):
                self.cleanup_stale(realm)
                raise AdapterError("StaleOwner")
            self.cleanup_stale(realm)
            raise AdapterError("WakeupLost")
        if woken != self.owner:
            self.cleanup_stale(realm)
            raise AdapterError("WrongOwner")
        self.state = "Woken"
        return ("Woken", ready_index)

    def resolve(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Woken":
            raise AdapterError("NotWoken")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        ready_found, ready_index, cancelled_found, cancelled_index = self._scan(realm)
        self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        if ready_found:
            return ("Winner", ready_index)
        if cancelled_found:
            return ("Cancelled", cancelled_index)
        return ("Retry", None)

    def cancel(self, sched, realm):
        should_wake = False
        if sched.is_live(self.owner) and self.state == "Blocked":
            st = task_state(sched, self.owner)
            if isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key:
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                self.release_live_tokens(realm)
                self.clear_flags()
                self.state = "Idle"
                raise
            if woken is None:
                self.release_live_tokens(realm)
                self.clear_flags()
                self.state = "Idle"
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                self.release_live_tokens(realm)
                self.clear_flags()
                self.state = "Idle"
                raise AdapterError("WrongOwner")
            woke = True
        released = self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        return {"cancelled_tokens": released, "woke": woke}


class OracleWaitset:
    """Independent specification oracle for the documented wait-set contract."""

    def __init__(self, owner, actor, wait_key, capacity):
        if not _valid_config(owner, actor, capacity):
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    @classmethod
    def new(cls, owner, actor, wait_key, capacity):
        return cls(owner, actor, wait_key, capacity)

    def init(self, owner, actor, wait_key, capacity):
        if self.state != "Idle":
            raise AdapterError("Busy")
        if not _valid_config(owner, actor, capacity):
            raise AdapterError("InvalidConfig")
        self.owner = owner
        self.actor = actor
        self.wait_key = wait_key
        self.capacity = capacity
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0
        self.state = "Idle"

    def live_token_count(self):
        return sum(1 for e in self.entries if e["token_live"])

    def entry(self, index):
        if index >= self.count or index >= MAX_WAITS:
            return None
        e = self.entries[index]
        return {
            "present": e["present"],
            "handle": e["handle"],
            "kind": e["kind"],
            "token_live": e["token_live"],
            "cancelled": e["cancelled"],
        }

    def _clear_flags(self):
        for e in self.entries:
            e["token_live"] = False
            e["cancelled"] = False

    def _cancel_token(self, realm, token):
        try:
            realm.cancel_wait(self.actor, token)
            return True
        except bm.ModelError:
            return False

    def _release(self, realm):
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self._cancel_token(realm, e["token"]):
                    released += 1
                e["token_live"] = False
        return released

    def _reset(self, realm):
        released = self._release(realm)
        self._clear_flags()
        self.state = "Idle"
        return released

    def add(self, sched, handle, kind):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        if self.count >= self.capacity or self.count >= MAX_WAITS:
            raise AdapterError("CapacityExhausted")
        self.entries[self.count] = {
            "present": True,
            "handle": handle,
            "kind": kind,
            "token": (0, 0),
            "token_live": False,
            "cancelled": False,
        }
        self.count += 1

    def clear(self, sched):
        if not sched.is_live(self.owner):
            raise AdapterError("StaleOwner")
        if self.state != "Idle":
            raise AdapterError("Busy")
        self.entries = [_empty_entry() for _ in range(MAX_WAITS)]
        self.count = 0

    def arm(self, sched, realm):
        if not sched.is_live(self.owner):
            self._reset(realm)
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
        ready_index = None
        i = 0
        while i < self.count:
            try:
                outcome = realm.wait(self.actor, self.entries[i]["handle"], self.entries[i]["kind"])
            except bm.ModelError:
                self._reset(realm)
                raise
            if outcome[0] == "Ready":
                ready_index = i
                break
            self.entries[i]["token"] = outcome[1]
            self.entries[i]["token_live"] = True
            i += 1
        if ready_index is not None:
            self._release(realm)
            self.state = "Idle"
            return ("Ready", ready_index)
        try:
            blocked = sched.block_current(self.wait_key)
        except bm.ModelError:
            self._reset(realm)
            raise
        if blocked != self.owner:
            self._reset(realm)
            raise AdapterError("WrongOwner")
        self.state = "Blocked"
        return ("Blocked", None)

    def _observe(self, realm):
        ready = None
        cancelled = None
        for i in range(self.count):
            e = self.entries[i]
            if e["cancelled"]:
                if cancelled is None:
                    cancelled = i
                continue
            if not e["token_live"]:
                continue
            try:
                status = realm.wait_status(self.actor, e["token"])
            except bm.ModelError as exc:
                if exc.kind != "StaleWait":
                    self._reset(realm)
                    raise
                self._cancel_token(realm, e["token"])
                e["token_live"] = False
                e["cancelled"] = True
                if cancelled is None:
                    cancelled = i
                continue
            if status == "Ready":
                if ready is None:
                    ready = i
            elif status == "Waiting":
                pass
            elif status in ("Cancelled", "Stale"):
                self._cancel_token(realm, e["token"])
                e["token_live"] = False
                e["cancelled"] = True
                if cancelled is None:
                    cancelled = i
            else:
                self._reset(realm)
                raise AdapterError("InvalidWaitState")
        return ready, cancelled

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self._reset(realm)
            raise AdapterError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        st = task_state(sched, self.owner)
        if not (isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key):
            self._reset(realm)
            raise AdapterError("WakeupLost")
        ready, cancelled = self._observe(realm)
        if ready is None and cancelled is None:
            return ("NotReady", None)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError:
            self._reset(realm)
            raise
        if woken is None:
            if not sched.is_live(self.owner):
                self._reset(realm)
                raise AdapterError("StaleOwner")
            self._reset(realm)
            raise AdapterError("WakeupLost")
        if woken != self.owner:
            self._reset(realm)
            raise AdapterError("WrongOwner")
        self.state = "Woken"
        if ready is not None:
            return ("Woken", ready)
        return ("WokenCancelled", cancelled)

    def resolve(self, sched, realm):
        if not sched.is_live(self.owner):
            self._reset(realm)
            raise AdapterError("StaleOwner")
        if self.state != "Woken":
            raise AdapterError("NotWoken")
        if sched.current != self.owner:
            raise AdapterError("NotRunning")
        ready, cancelled = self._observe(realm)
        self._reset(realm)
        if ready is not None:
            return ("Winner", ready)
        if cancelled is not None:
            return ("Cancelled", cancelled)
        return ("Retry", None)

    def cancel(self, sched, realm):
        should_wake = False
        if sched.is_live(self.owner) and self.state == "Blocked":
            st = task_state(sched, self.owner)
            if isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key:
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                self._reset(realm)
                raise
            if woken is None:
                self._reset(realm)
                raise AdapterError("WakeupLost")
            if woken != self.owner:
                self._reset(realm)
                raise AdapterError("WrongOwner")
            woke = True
        released = self._reset(realm)
        return {"cancelled_tokens": released, "woke": woke}


class FaultScheduler:
    """Deterministic fault-injection wrapper around the real scheduler model."""

    def __init__(self, inner):
        self.inner = inner
        self.fail_block_once = False
        self._wake_override_set = False
        self._wake_override = None

    def set_wake_override(self, value):
        self._wake_override_set = True
        self._wake_override = value

    def block_current(self, wait_key):
        if self.fail_block_once:
            self.fail_block_once = False
            raise bm.ModelError("CounterOverflow")
        return self.inner.block_current(wait_key)

    def wake_one(self, wait_key):
        if self._wake_override_set:
            self._wake_override_set = False
            value = self._wake_override
            if isinstance(value, Exception):
                raise value
            return value
        return self.inner.wake_one(wait_key)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def snapshot(sched, realm, w):
    s = sched.inner if isinstance(sched, FaultScheduler) else sched
    return {
        "waitset": {
            "state": w.state,
            "count": w.count,
            "capacity": w.capacity,
            "wait_key": w.wait_key,
            "owner": w.owner,
            "actor": w.actor,
            "live_token_count": w.live_token_count(),
            "entries": [dict(e) for e in w.entries],
        },
        "scheduler": {
            "current": s.current,
            "now_ticks": s.now_ticks,
            "min_vruntime": s.min_vruntime,
            "next_order": s.next_order,
            "active_count": s.active_count(),
            "blocked_count": s.blocked_count(),
            "waiter_count": s.waiter_count(w.wait_key),
            "audit_ok": s.audit_ok(),
            "slots": [dict(rec) for rec in s.slots],
        },
        "realm": {
            "counts": realm.counts(),
            "audit": realm.audit(),
            "endpoints": [dict(rec) for rec in realm.endpoints],
            "handles": [
                {**rec, "rights": sorted(rec["rights"])} for rec in realm.handles
            ],
            "messages": [dict(rec) for rec in realm.messages],
            "waits": [dict(rec) for rec in realm.waits],
            "next_sequence": realm.next_sequence,
            "fail_close_once": realm.fail_close_once,
        },
    }


def sched_cfg(max_tasks=4):
    return {
        "max_tasks": max_tasks,
        "base_slice": 4,
        "wakeup_credit": 1,
        "starvation_threshold": 100,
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


def actor_of(tid):
    return bm.actor_of(tid)


def pick_one(sched):
    tid = sched.pick_next()
    if tid is None:
        raise bm.ModelError("NoRunningTask")
    return tid


def parse_constants():
    sched_path = ROOT / "components/scheduler/scheduler.blood"
    ipc_path = ROOT / "components/ipc/ipc.blood"
    return bm.parse_scheduler_source(sched_path), bm.parse_ipc_source(ipc_path)
