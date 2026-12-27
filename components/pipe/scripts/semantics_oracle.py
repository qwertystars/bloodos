#!/usr/bin/env python3
"""Clean-room lineage/authority oracle for the close-lineage pipe fix.

This module deliberately does not import `pipe_model.py`. It re-derives the
handle-table close/revoke/reuse rules from the documented contract so the
fixed Blood model can be checked against an independent implementation. It is
host-model evidence only, not Blood execution or a compiler check.
"""
from __future__ import annotations

MAX_HANDLES = 16
U64_MAX = (1 << 64) - 1
ALL = (True, True, True)  # (send, receive, manage)


class OracleError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _subset(child, parent) -> bool:
    return all((not c) or p for c, p in zip(child, parent))


class LineageOracle:
    """Independent slot-table oracle for grant/close/revoke/reuse lineage."""

    def __init__(self, owner: int, capacity: int, *, init: bool = True):
        self.capacity = 0
        self.endpoint_generation = 0
        self.slots = [
            {
                "gen": 0,
                "state": "Free",
                "closed": False,
                "holder": 0,
                "rights": (False, False, False),
                "parent": None,
            }
            for _ in range(MAX_HANDLES)
        ]
        self.handle_count = 0
        if init:
            self.root = self.init(owner, capacity)

    def init(self, owner: int, capacity: int):
        if self.handle_count != 0:
            raise OracleError("Busy")
        if owner == 0:
            raise OracleError("InvalidActor")
        if not (1 <= capacity <= 512):
            raise OracleError("InvalidCapacity")
        if self.endpoint_generation == U64_MAX:
            raise OracleError("GenerationExhausted")
        if self.slots[0]["gen"] == U64_MAX:
            raise OracleError("GenerationExhausted")
        self.endpoint_generation += 1
        self.capacity = capacity
        self.handle_count = 0
        for rec in self.slots:
            gen = rec["gen"]
            rec.update(
                gen=gen, state="Free", closed=False, holder=0,
                rights=(False, False, False), parent=None,
            )
        gen = self.slots[0]["gen"] + 1
        self.slots[0].update(
            gen=gen, state="Live", closed=False, holder=owner,
            rights=ALL, parent=None,
        )
        self.handle_count = 1
        return (1, gen)

    def _any(self, handle):
        hid, gen = handle
        if hid < 1 or hid > MAX_HANDLES:
            return None
        slot = hid - 1
        rec = self.slots[slot]
        if rec["gen"] != gen or rec["state"] == "Free":
            return None
        return slot

    def _live(self, handle):
        slot = self._any(handle)
        if slot is not None and self.slots[slot]["state"] == "Live":
            return slot
        return None

    def _lineage(self, handle):
        slot = self._any(handle)
        if slot is None:
            return None
        rec = self.slots[slot]
        if rec["state"] == "Live" or (
            rec["state"] == "Revoked" and rec["closed"]
        ):
            return slot
        return None

    def _index(self, handle):
        hid, gen = handle
        if hid < 1 or hid > MAX_HANDLES:
            raise OracleError("StaleHandle")
        rec = self.slots[hid - 1]
        if rec["gen"] != gen or rec["state"] == "Free":
            raise OracleError("StaleHandle")
        if rec["state"] == "Revoked":
            raise OracleError("RevokedHandle")
        return hid - 1

    def _lineage_live(self, handle) -> bool:
        cur = handle
        for _ in range(MAX_HANDLES + 1):
            slot = self._lineage(cur)
            if slot is None:
                return False
            parent = self.slots[slot]["parent"]
            if parent is None:
                return True
            cur = parent
        return False

    def _referenced_by_live(self, slot: int) -> bool:
        target = (slot + 1, self.slots[slot]["gen"])
        for i, rec in enumerate(self.slots):
            if rec["state"] != "Live":
                continue
            cur = (i + 1, rec["gen"])
            for _ in range(MAX_HANDLES + 1):
                if cur == target:
                    return True
                idx = self._any(cur)
                if idx is None:
                    break
                parent = self.slots[idx]["parent"]
                if parent is None:
                    break
                cur = parent
        return False

    def _reusable(self):
        for i, rec in enumerate(self.slots):
            if rec["state"] == "Free":
                return i
            if rec["state"] == "Revoked":
                if not rec["closed"] or not self._referenced_by_live(i):
                    return i
        return None

    def _manage_ancestor(self, actor, target, endpoint_generation) -> bool:
        idx = self._any(target)
        if idx is None:
            return False
        cur = self.slots[idx]
        for _ in range(MAX_HANDLES + 1):
            parent = cur["parent"]
            if parent is None:
                return False
            pi = self._lineage(parent)
            if pi is None:
                return False
            prec = self.slots[pi]
            if (
                prec["state"] == "Live"
                and prec["holder"] == actor
                and prec["rights"][2]
                and self.endpoint_generation == endpoint_generation
            ):
                return True
            cur = prec
        return False

    def _is_target_or_descendant(self, slot: int, target) -> bool:
        cur = (slot + 1, self.slots[slot]["gen"])
        for _ in range(MAX_HANDLES + 1):
            if cur == target:
                return True
            idx = self._any(cur)
            if idx is None:
                return False
            cur = self.slots[idx]["parent"]
            if cur is None:
                return False
        return False

    def read_closed(self) -> bool:
        return not any(
            rec["state"] == "Live" and rec["rights"][1] for rec in self.slots
        )

    def write_closed(self) -> bool:
        return not any(
            rec["state"] == "Live" and rec["rights"][0] for rec in self.slots
        )

    def closed(self) -> bool:
        return self.read_closed() and self.write_closed()

    def grant(self, actor, parent, holder, rights):
        if actor == 0 or holder == 0:
            raise OracleError("InvalidActor")
        p_idx = self._index(parent)
        p_rec = self.slots[p_idx]
        if p_rec["holder"] != actor:
            raise OracleError("WrongHolder")
        if self.closed():
            raise OracleError("Closed")
        if not p_rec["rights"][2]:
            raise OracleError("RightMissing")
        if not self._lineage_live(parent):
            raise OracleError("RevokedHandle")
        if not any(rights):
            raise OracleError("InvalidRights")
        if not _subset(rights, p_rec["rights"]):
            raise OracleError("RightsEscalation")
        if rights[1] and self.read_closed():
            raise OracleError("Closed")
        if rights[0] and self.write_closed():
            raise OracleError("Closed")
        if self.handle_count >= MAX_HANDLES:
            raise OracleError("HandleLimit")
        h_idx = self._reusable()
        if h_idx is None:
            raise OracleError("HandleLimit")
        if self.slots[h_idx]["gen"] == U64_MAX:
            raise OracleError("GenerationExhausted")
        gen = self.slots[h_idx]["gen"] + 1
        self.slots[h_idx] = {
            "gen": gen,
            "state": "Live",
            "closed": False,
            "holder": holder,
            "rights": rights,
            "parent": parent,
        }
        self.handle_count += 1
        return (h_idx + 1, gen)

    def close(self, actor, handle):
        if actor == 0:
            raise OracleError("InvalidActor")
        ti = self._index(handle)
        target = self.slots[ti]
        if target["holder"] != actor:
            raise OracleError("WrongHolder")
        target["state"] = "Revoked"
        target["closed"] = True
        self.handle_count -= 1

    def revoke(self, actor, handle):
        if actor == 0:
            raise OracleError("InvalidActor")
        ti = self._index(handle)
        target = self.slots[ti]
        if target["holder"] != actor and not self._manage_ancestor(
            actor, handle, self.endpoint_generation
        ):
            raise OracleError("NotAuthorized")
        victims = []
        for i, rec in enumerate(self.slots):
            if rec["state"] == "Live" and self._is_target_or_descendant(i, handle):
                victims.append(i)
        for i in victims:
            self.slots[i]["state"] = "Revoked"
            self.slots[i]["closed"] = False
        self.handle_count -= len(victims)
        return len(victims)

    def audit(self) -> dict:
        count = 0
        first = None

        def note(v):
            nonlocal count, first
            if count == 0:
                first = v
            count += 1

        live = 0
        for i, rec in enumerate(self.slots):
            if rec["state"] != "Live":
                continue
            live += 1
            if (
                rec["gen"] == 0 or rec["holder"] == 0 or rec["closed"]
                or not any(rec["rights"])
            ):
                note("HandleShape")
            if rec["parent"] is not None:
                pi = self._any(rec["parent"])
                if pi is None:
                    note("HandleLineage")
                else:
                    p_rec = self.slots[pi]
                    if p_rec["state"] == "Live" or (
                        p_rec["state"] == "Revoked" and p_rec["closed"]
                    ):
                        if not _subset(rec["rights"], p_rec["rights"]):
                            note("HandleRightsEscalation")
                    else:
                        note("HandleLineage")
                if not self._lineage_live((i + 1, rec["gen"])):
                    note("HandleLineage")
        if live != self.handle_count:
            note("HandleCountMismatch")
        return {"count": count, "first": first}

    def semantic_snapshot(self) -> dict:
        handles = {}
        for i, rec in enumerate(self.slots):
            if rec["state"] == "Free":
                continue
            handles[f"{i + 1}:{rec['gen']}"] = {
                "state": rec["state"],
                "closed": rec["closed"],
                "parent": list(rec["parent"]) if rec["parent"] is not None else None,
                "rights": list(rec["rights"]),
            }
        return {
            "handle_count": self.handle_count,
            "audit": self.audit(),
            "handles": handles,
        }
