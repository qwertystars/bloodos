#!/usr/bin/env python3
"""Consolidated models for the waitset-ready candidate.

Vendored review model/spec classes over the published scheduler/IPC reference
model; no sibling lane path is read at runtime. This module only adds the corrected
post-failure transition for wake failures: release/cancel live realm tokens
but retain Blocked state and the owner wake obligation so retry notify/cancel
can still wake the blocked owner.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import waitset_models as rm  # noqa: E402
import blood_model as bm  # noqa: E402


class CorrectedWaitset(rm.FixedWaitset):
    """Model of the corrected lane waitset.blood."""

    def _owner_blocked_on_key(self, sched):
        st = rm.task_state(sched, self.owner)
        return isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key

    def _release_blocked_tokens(self, realm):
        """Cancel live tokens, mark entries cancelled, keep state Blocked."""
        released = 0
        for e in self.entries:
            if e["token_live"]:
                if self.cancel_token(realm, e["token"]):
                    released += 1
                e["token_live"] = False
                e["cancelled"] = True
        return released

    def notify(self, sched, realm):
        if not sched.is_live(self.owner):
            self.cleanup_stale(realm)
            raise rm.AdapterError("StaleOwner")
        if self.state == "Idle":
            return ("NotArmed", None)
        if self.state == "Woken":
            return ("AlreadyWoken", None)
        if not self._owner_blocked_on_key(sched):
            self.cleanup_stale(realm)
            raise rm.AdapterError("WakeupLost")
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
                        self._release_blocked_tokens(realm)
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
                        self._release_blocked_tokens(realm)
                        raise rm.AdapterError("InvalidWaitState")
            i += 1
        if not ready_found and not cancelled_found:
            return ("NotReady", None)
        try:
            woken = sched.wake_one(self.wait_key)
        except bm.ModelError:
            self._release_blocked_tokens(realm)
            raise
        if woken is None:
            if not sched.is_live(self.owner):
                self.cleanup_stale(realm)
                raise rm.AdapterError("StaleOwner")
            if self._owner_blocked_on_key(sched):
                self._release_blocked_tokens(realm)
            else:
                self.cleanup_stale(realm)
            raise rm.AdapterError("WakeupLost")
        if woken != self.owner:
            self._release_blocked_tokens(realm)
            raise rm.AdapterError("WrongOwner")
        self.state = "Woken"
        if ready_found:
            return ("Woken", ready_index)
        return ("WokenCancelled", cancelled_index)

    def cancel(self, sched, realm):
        should_wake = False
        if sched.is_live(self.owner) and self.state == "Blocked":
            st = rm.task_state(sched, self.owner)
            if isinstance(st, tuple) and st[0] == "Blocked" and st[1] == self.wait_key:
                should_wake = True
        woke = False
        if should_wake:
            try:
                woken = sched.wake_one(self.wait_key)
            except bm.ModelError:
                self._release_blocked_tokens(realm)
                raise
            if woken is None:
                if self._owner_blocked_on_key(sched):
                    self._release_blocked_tokens(realm)
                else:
                    self.cleanup_stale(realm)
                raise rm.AdapterError("WakeupLost")
            if woken != self.owner:
                self._release_blocked_tokens(realm)
                raise rm.AdapterError("WrongOwner")
            woke = True
        released = self.release_live_tokens(realm)
        self.clear_flags()
        self.state = "Idle"
        return {"cancelled_tokens": released, "woke": woke}


SC, IC = rm.parse_constants()
MODELS = {
    "baseline": rm.ActualWaitset,
    "review-patch": rm.FixedWaitset,
    "corrected": CorrectedWaitset,
}
