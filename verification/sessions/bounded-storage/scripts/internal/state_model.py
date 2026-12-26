#!/usr/bin/env python3
"""Independent bounded source model for published/ready/quota session variants.

This is a Python re-derivation of the pinned Blood sources under
published components/sessions plus packaged ready/quota_release Blood deltas. It is intentionally independent of the sibling
sibling oracles and is only a
deterministic model, not Blood compiler/VM/native/QEMU evidence.

Scope: policy operations only, bounded small configurations, no heap layout,
stack, timing, or secure-handle claims.
"""
from __future__ import annotations

import copy
from typing import Any

U64_MAX = (1 << 64) - 1
RIGHT_NAMES = ("view", "input", "share", "delegate")

VARIANTS = {
    "published_host": {
        "storage": "host",
        "typed_generation": False,
        "guest_api": False,
        "policy_family": "published",
    },
    "ready_host": {
        "storage": "host",
        "typed_generation": False,
        "guest_api": True,
        "policy_family": "ready",
    },
    "ready_guest": {
        "storage": "ready_guest",
        "typed_generation": False,
        "guest_api": True,
        "policy_family": "ready",
    },
    "quota_host": {
        "storage": "host",
        "typed_generation": True,
        "guest_api": True,
        "policy_family": "quota",
    },
    "quota_guest": {
        "storage": "quota_guest",
        "typed_generation": True,
        "guest_api": True,
        "policy_family": "quota",
    },
}

# Failure names as they appear in the Blood sources.
FAILURES = {
    "InvalidConfig",
    "SessionLimit",
    "MainDisplayInUse",
    "SessionNotFound",
    "SessionClosed",
    "SessionFailed",
    "DisplayLimit",
    "MemoryBudgetExceeded",
    "DisplayAlreadyOpen",
    "DisplayStartFailed",
    "DisplayNotFound",
    "StaleDisplay",
    "NotDisplayOwner",
    "NotAuthorized",
    "InvalidTarget",
    "InvalidRights",
    "InvalidTtl",
    "ClockOverflow",
    "ExpiryOverflow",
    "RightMissing",
    "AccessDenied",
    "RightsEscalation",
    "DelegationDepthExceeded",
    "CapabilityLimit",
    "CapabilityNotFound",
    "WrongHolder",
    "Revoked",
    "Expired",
    "AlreadyRevoked",
    "AlreadyClosed",
    "TeardownIncomplete",
    "GenerationExhausted",
}


class Result:
    """Ok/Err result with stable JSON-friendly representation."""

    __slots__ = ("ok", "value", "error")

    def __init__(self, ok: bool, value=None, error: str | None = None):
        self.ok = ok
        self.value = value
        self.error = error

    def __repr__(self) -> str:
        if self.ok:
            return f"Ok({self.value!r})"
        return f"Err({self.error})"

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Result)
            and self.ok == other.ok
            and self.value == other.value
            and self.error == other.error
        )

    def as_json(self) -> dict[str, Any]:
        if self.ok:
            return {"status": "ok", "value": self.value}
        return {"status": "err", "error": self.error}


def ok(value=None) -> Result:
    return Result(True, value=value)


def err(name: str) -> Result:
    assert name in FAILURES, name
    return Result(False, error=name)


def rights_mask(rights: Any) -> tuple[str, ...]:
    if isinstance(rights, (tuple, list)):
        vals = tuple(sorted(set(rights)))
    else:
        vals = (rights,)
    for r in vals:
        assert r in RIGHT_NAMES, r
    return vals


def rights_has(rights: tuple[str, ...], right: str) -> bool:
    assert right in RIGHT_NAMES, right
    return right in rights


def rights_empty(rights: tuple[str, ...]) -> bool:
    return not rights


def rights_subset(child: tuple[str, ...], parent: tuple[str, ...]) -> bool:
    return set(child).issubset(set(parent))


def default_config(**overrides) -> dict[str, Any]:
    cfg = {
        "max_sessions": 8,
        "max_displays": 4,
        "main_display": 99,
        "first_agent_display": 101,
        "display_memory_units": 6,
        "memory_budget_units": 24,
        "max_delegation_depth": 3,
        "max_capabilities": 16,
        "max_ttl_ticks": 100,
    }
    cfg.update(overrides)
    return cfg


class Model:
    """One variant's deterministic policy state machine."""

    def __init__(self, variant: str, config: dict[str, Any] | None = None):
        if variant not in VARIANTS:
            raise ValueError(f"unknown variant {variant}")
        self.variant = variant
        self.spec = VARIANTS[variant]
        self.storage = self.spec["storage"]
        self.typed_generation = self.spec["typed_generation"]
        self.config = default_config()
        if config:
            self.config.update(config)
        self.clock = 0
        self.next_session = 1
        self.next_cap = 1
        self.sessions: list[dict[str, Any]] = []
        self.displays: list[dict[str, Any]] = []
        self.caps: list[dict[str, Any]] = []
        self.memory_used = 0
        self.fail_start_once: int | None = None
        self.fail_teardown_once: int | None = None
        self.tombstones: list[dict[str, int]] = []
        self._init_displays()

    # ---- storage/capacity views -----------------------------------------
    @property
    def is_guest(self) -> bool:
        return self.storage in ("ready_guest", "quota_guest")

    @property
    def is_quota_guest(self) -> bool:
        return self.storage == "quota_guest"

    @property
    def is_ready_guest(self) -> bool:
        return self.storage == "ready_guest"

    def session_capacity(self) -> int:
        return 8 if self.is_guest else U64_MAX

    def display_capacity(self) -> int:
        return 5 if self.is_guest else U64_MAX

    def cap_capacity(self) -> int:
        return 16 if self.is_guest else U64_MAX

    def clone(self) -> "Model":
        m = Model.__new__(Model)
        m.variant = self.variant
        m.spec = self.spec
        m.storage = self.storage
        m.typed_generation = self.typed_generation
        m.config = copy.deepcopy(self.config)
        m.clock = self.clock
        m.next_session = self.next_session
        m.next_cap = self.next_cap
        m.sessions = copy.deepcopy(self.sessions)
        m.displays = copy.deepcopy(self.displays)
        m.caps = copy.deepcopy(self.caps)
        m.memory_used = self.memory_used
        m.fail_start_once = self.fail_start_once
        m.fail_teardown_once = self.fail_teardown_once
        m.tombstones = copy.deepcopy(self.tombstones)
        return m

    def key(self) -> str:
        """Canonical full internal state key for bounded search dedup."""
        import json

        doc = {
            "v": self.variant,
            "c": self.config,
            "clock": self.clock,
            "ns": self.next_session,
            "nc": self.next_cap,
            "s": self.sessions,
            "d": self.displays,
            "caps": self.caps,
            "mem": self.memory_used,
            "fs": self.fail_start_once,
            "ft": self.fail_teardown_once,
            "t": self.tombstones,
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    # ---- initialization / config ---------------------------------------
    def _validate_config(self, config: dict[str, Any]) -> Result:
        if config["max_ttl_ticks"] == 0 or config["display_memory_units"] == 0:
            return err("InvalidConfig")
        if config["first_agent_display"] <= config["main_display"]:
            return err("InvalidConfig")
        if config["max_displays"] > 0 and config["first_agent_display"] > (
            U64_MAX - (config["max_displays"] - 1)
        ):
            return err("InvalidConfig")
        if self.is_guest:
            if config["max_sessions"] > 8:
                return err("InvalidConfig")
            if config["max_displays"] > 4:
                return err("InvalidConfig")
            if config["max_capabilities"] > 16:
                return err("InvalidConfig")
        return ok()

    def _init_displays(self) -> Result:
        r = self._validate_config(self.config)
        if not r.ok:
            self.invalid_config = True
            return r
        self.invalid_config = False
        if self.is_guest and self.config["max_displays"] > self.display_capacity() - 1:
            self.invalid_config = True
            return err("InvalidConfig")
        initial_gen = int(self.config.get("initial_display_generation", 0)) if self.typed_generation else 0
        if self.displays:
            return err("InvalidConfig")
        self.displays.append(
            {
                "number": self.config["main_display"],
                "generation": initial_gen,
                "state": "Free",
                "owner": None,
            }
        )
        for offset in range(self.config["max_displays"]):
            self.displays.append(
                {
                    "number": self.config["first_agent_display"] + offset,
                    "generation": initial_gen,
                    "state": "Free",
                    "owner": None,
                }
            )
        return ok()

    # ---- find helpers ---------------------------------------------------
    def find_session_index(self, sid: int) -> int | None:
        for i, s in enumerate(self.sessions):
            if s["id"] == sid:
                return i
        return None

    def find_display_index(self, number: int) -> int | None:
        for i, d in enumerate(self.displays):
            if d["number"] == number:
                return i
        return None

    def find_cap_index(self, cid: int) -> int | None:
        for i, c in enumerate(self.caps):
            if c["id"] == cid:
                return i
        return None

    def display_record_for_handle(self, display: tuple[int, int]) -> int | None:
        number, generation = display
        di = self.find_display_index(number)
        if di is None:
            return None
        if self.displays[di]["generation"] != generation:
            return None
        return di

    def session_was_issued(self, sid: int) -> bool:
        if self.is_quota_guest:
            return sid >= 1 and sid < self.next_session
        if self.is_ready_guest:
            return sid != 0 and sid < self.next_session
        return False

    def _is_reclaimed_closed(self, sid: int) -> bool:
        # Host stores never reclaim; published host absent ids are not issued.
        if not self.is_guest:
            return False
        return self.session_was_issued(sid)

    def require_live_session(self, sid: int) -> Result:
        si = self.find_session_index(sid)
        if si is None:
            if self.session_was_issued(sid):
                return err("SessionClosed")
            return err("SessionNotFound")
        state = self.sessions[si]["state"]
        if state == "Live":
            return ok(si)
        if state == "Closed":
            return err("SessionClosed")
        return err("SessionFailed")

    # ---- counts/accounting ---------------------------------------------
    def active_session_count(self) -> int:
        return sum(1 for s in self.sessions if s["state"] != "Closed")

    def active_agent_display_count(self) -> int:
        # Published/ready/quota metrics count private records owned/held; host
        # displays list includes the main display and all configured private
        # records. Guest fixed arrays retain C-style trailing empties but the
        # source's count() only sees declared entries; empty entries have
        # number 0 and Free, so they do not contribute. We model only declared
        # display records (initialized main + max_displays).
        count = 0
        for d in self.displays:
            if d["number"] != self.config["main_display"] and d["state"] != "Free":
                count += 1
        return count

    def expected_memory_used(self) -> int:
        total = 0
        for d in self.displays:
            if d["number"] != self.config["main_display"] and d["state"] != "Free":
                total += self.config["display_memory_units"]
        return total

    def active_capability_count(self) -> int:
        return sum(
            1 for c in self.caps if (not c["revoked"]) and self.clock < c["expires_at"]
        )

    # ---- queries --------------------------------------------------------
    def now(self) -> Result:
        return ok(self.clock)

    def session(self, sid: int) -> Result:
        si = self.find_session_index(sid)
        if si is None:
            return ok(None)
        return ok(copy.deepcopy(self.sessions[si]))

    def session_state(self, sid: int) -> Result:
        si = self.find_session_index(sid)
        if si is not None:
            return ok(self.sessions[si]["state"])
        if self._is_reclaimed_closed(sid):
            return ok("Closed")
        return ok(None)

    def display_of(self, sid: int) -> Result:
        si = self.find_session_index(sid)
        if si is None:
            return ok(None)
        return ok(self.sessions[si]["display"])

    def display_status(self, display: tuple[int, int]) -> Result:
        number, generation = display
        di = self.find_display_index(number)
        if di is None:
            return ok("Stale")
        rec = self.displays[di]
        if rec["generation"] != generation:
            return ok("Stale")
        if rec["state"] == "Free":
            return ok("Free")
        return ok(f"{rec['state']}:{rec['owner']}")

    def memory_used_q(self) -> Result:
        return ok(self.memory_used)

    def capability(self, cid: int) -> Result:
        ci = self.find_cap_index(cid)
        if ci is None:
            return ok(None)
        return ok(copy.deepcopy(self.caps[ci]))

    def capabilities_of(self, holder: int) -> Result:
        # Realm (all three host variants) has Vec-returning capabilities_of;
        # GuestRealm intentionally lacks it (IC-7).
        if self.storage != "host":
            return err("CapabilityNotFound")
        return ok([copy.deepcopy(c) for c in self.caps if c["holder"] == holder])

    def active_capabilities(self) -> Result:
        return ok(self.active_capability_count())

    def active_sessions(self) -> Result:
        return ok(self.active_session_count())

    def active_displays(self) -> Result:
        return ok(self.active_agent_display_count())

    # ---- audit ----------------------------------------------------------
    def audit(self) -> Result:
        issues: list[str] = []
        for i in range(len(self.sessions)):
            for j in range(i + 1, len(self.sessions)):
                if self.sessions[i]["id"] == self.sessions[j]["id"]:
                    issues.append("DuplicateSessionId")
        if self.active_session_count() > self.config["max_sessions"]:
            issues.append("SessionCapacityExceeded")
        if self.is_guest and len(self.sessions) > self.session_capacity():
            issues.append("SessionCapacityExceeded")
        for i in range(len(self.displays)):
            for j in range(i + 1, len(self.displays)):
                if self.displays[i]["number"] == self.displays[j]["number"]:
                    issues.append("DuplicateDisplayNumber")
        if self.active_agent_display_count() > self.config["max_displays"]:
            issues.append("DisplayCapacityExceeded")
        if self.is_guest and len(self.displays) > self.display_capacity():
            issues.append("DisplayCapacityExceeded")
        expected_memory = self.expected_memory_used()
        if (
            expected_memory != self.memory_used
            or self.memory_used > self.config["memory_budget_units"]
        ):
            issues.append("MemoryAccounting")
        for sess in self.sessions:
            display = sess["display"]
            exp_smem = (
                self.config["display_memory_units"]
                if display is not None and display[0] != self.config["main_display"]
                else 0
            )
            if sess["memory_units"] != exp_smem:
                issues.append("MemoryAccounting")
            state = sess["state"]
            if state == "Closed":
                if display is not None:
                    issues.append("SessionDisplayMismatch")
            elif state.startswith("Failed:"):
                reason = state.split(":", 1)[1]
                if reason == "DisplayStartFailed":
                    if display is not None:
                        issues.append("SessionDisplayMismatch")
                elif reason == "TeardownIncomplete":
                    if display is None:
                        issues.append("HeldDisplayStateMismatch")
            elif state == "Live":
                if sess["kind"] == "Human":
                    if display is None or display[0] != self.config["main_display"]:
                        issues.append("SessionDisplayMismatch")
            if display is not None:
                di = self.display_record_for_handle(display)
                if di is None:
                    issues.append("SessionDisplayMismatch")
                else:
                    rec = self.displays[di]
                    if state == "Live":
                        if rec["state"] == "Owned":
                            if rec["owner"] != sess["id"]:
                                issues.append("DisplayOwnerMismatch")
                        elif rec["state"] == "Free":
                            issues.append("SessionDisplayMismatch")
                        else:
                            issues.append("DisplayOwnerMismatch")
                    elif state.startswith("Failed:"):
                        reason = state.split(":", 1)[1]
                        if reason == "TeardownIncomplete":
                            if rec["state"] == "Held":
                                if rec["owner"] != sess["id"]:
                                    issues.append("DisplayOwnerMismatch")
                            else:
                                issues.append("HeldDisplayStateMismatch")
                        elif reason == "DisplayStartFailed":
                            issues.append("SessionDisplayMismatch")
                    elif state == "Closed":
                        issues.append("SessionDisplayMismatch")
        for rec in self.displays:
            handle = (rec["number"], rec["generation"])
            if rec["state"] == "Free":
                continue
            if rec["state"] == "Owned":
                si = self.find_session_index(rec["owner"])
                if si is None:
                    issues.append("DisplayOwnerMismatch")
                else:
                    sess = self.sessions[si]
                    if sess["state"] != "Live" or sess["display"] != handle:
                        issues.append("DisplayOwnerMismatch")
                    if sess["kind"] == "Human":
                        if rec["number"] != self.config["main_display"]:
                            issues.append("DisplayOwnerMismatch")
                    else:
                        if rec["number"] == self.config["main_display"]:
                            issues.append("DisplayOwnerMismatch")
            elif rec["state"] == "Held":
                si = self.find_session_index(rec["owner"])
                if si is None:
                    issues.append("HeldDisplayStateMismatch")
                else:
                    sess = self.sessions[si]
                    teardown_failed = sess["state"] == "Failed:TeardownIncomplete"
                    if not teardown_failed or sess["display"] != handle:
                        issues.append("HeldDisplayStateMismatch")
        for i in range(len(self.caps)):
            for j in range(i + 1, len(self.caps)):
                if self.caps[i]["id"] == self.caps[j]["id"]:
                    issues.append("DuplicateCapabilityId")
        if self.active_capability_count() > self.config["max_capabilities"]:
            issues.append("CapabilityLimitExceeded")
        if self.is_guest and len(self.caps) > self.cap_capacity():
            issues.append("CapabilityLimitExceeded")
        for c in self.caps:
            if (
                c["depth"] == 0
                or c["depth"] > self.config["max_delegation_depth"]
                or rights_empty(c["rights"])
                or c["expires_at"] <= c["created_at"]
            ):
                issues.append("CapabilityShape")
            if c["parent"] is not None:
                pi = self.find_cap_index(c["parent"])
                if pi is None:
                    issues.append("CapabilityLineage")
                else:
                    p = self.caps[pi]
                    if (
                        c["depth"] != p["depth"] + 1
                        or c["display"] != p["display"]
                        or c["issuer"] != p["holder"]
                    ):
                        issues.append("CapabilityLineage")
                    if not rights_subset(c["rights"], p["rights"]):
                        issues.append("CapabilityRightsEscalation")
                    if c["expires_at"] > p["expires_at"]:
                        issues.append("CapabilityExpiryEscalation")
                    if p["revoked"] and not c["revoked"]:
                        issues.append("CapabilityRevokedAncestor")
            else:
                if c["depth"] != 1:
                    issues.append("CapabilityLineage")
            if not c["revoked"]:
                hi = self.find_session_index(c["holder"])
                if hi is None or self.sessions[hi]["state"] != "Live":
                    issues.append("CapabilityDeadHolder")
                ii = self.find_session_index(c["issuer"])
                if ii is None or self.sessions[ii]["state"] != "Live":
                    issues.append("CapabilityDeadIssuer")
                di = self.display_record_for_handle(c["display"])
                if di is None:
                    issues.append("CapabilityStaleDisplay")
                else:
                    st = self.displays[di]["state"]
                    if st == "Owned":
                        if c["parent"] is None and self.displays[di]["owner"] != c["issuer"]:
                            issues.append("CapabilityLineage")
                    elif st == "Free":
                        issues.append("CapabilityStaleDisplay")
                    else:
                        issues.append("CapabilityHeldDisplay")
        return ok(issues)

    # ---- mutation helpers ----------------------------------------------
    def _next_generation(self, current: int) -> Result:
        if self.typed_generation:
            if current == U64_MAX:
                return err("GenerationExhausted")
            return ok(current + 1)
        # Published/ready have unchecked u64 increments; arithmetic overflow is
        # outside the bounded model unless explicitly probed at U64_MAX.
        if current == U64_MAX:
            return err("UncheckedOverflowModelBoundary")
        return ok(current + 1)

    def _reclaim_sessions(self) -> None:
        if self.is_ready_guest:
            for i, s in enumerate(self.sessions):
                if s["state"] == "Closed":
                    del self.sessions[i]
                    return
        elif self.is_quota_guest:
            self.sessions = [s for s in self.sessions if s["state"] != "Closed"]

    def _reclaim_one_capability(self, now: int) -> bool:
        if not self.is_ready_guest:
            return False
        for i, c in enumerate(self.caps):
            if c["revoked"] or now >= c["expires_at"]:
                referenced = False
                for j, other in enumerate(self.caps):
                    if j != i and other["parent"] == c["id"]:
                        referenced = True
                        break
                if not referenced:
                    del self.caps[i]
                    return True
        return False

    def _reclaim_caps(self, now: int) -> None:
        if not self.is_quota_guest:
            return
        read = len(self.caps)
        while read > 0:
            read -= 1
            c = self.caps[read]
            if c["revoked"] and len(self.tombstones) < 8:
                self.tombstones.append({"id": c["id"], "holder": c["holder"]})
                del self.caps[read]

    def _revocation_tombstone(self, cid: int) -> int | None:
        if not self.is_quota_guest:
            return None
        for t in self.tombstones:
            if t["id"] == cid:
                return t["holder"]
        return None

    def _missing_cap_failure(self, actor: int, cap: int) -> str:
        holder = self._revocation_tombstone(cap)
        if holder is not None:
            if holder != actor:
                return "WrongHolder"
            return "Revoked"
        return "CapabilityNotFound"

    def _missing_revoke_failure(self, cap: int) -> str:
        if self._revocation_tombstone(cap) is not None:
            return "AlreadyRevoked"
        return "CapabilityNotFound"

    def _cap_is_revoked(self, cid: int) -> bool:
        ci = self.find_cap_index(cid)
        if ci is None:
            return True
        return bool(self.caps[ci]["revoked"])

    def _is_display_owner_actor(self, actor: int, display: tuple[int, int]) -> bool:
        di = self.display_record_for_handle(display)
        if di is None:
            return False
        rec = self.displays[di]
        if rec["state"] in ("Owned", "Held"):
            return rec["owner"] == actor
        return False

    def _checked_expiry(self, ttl: int) -> Result:
        if ttl == 0 or ttl > self.config["max_ttl_ticks"]:
            return err("InvalidTtl")
        if self.clock > U64_MAX - ttl:
            return err("ExpiryOverflow")
        return ok(self.clock + ttl)

    def _validate_display_owner(self, owner: int, display: tuple[int, int]) -> Result:
        number, generation = display
        di = self.find_display_index(number)
        if di is None:
            return err("DisplayNotFound")
        rec = self.displays[di]
        if rec["generation"] != generation:
            return err("StaleDisplay")
        if rec["state"] == "Free":
            return err("StaleDisplay")
        if rec["state"] == "Owned":
            if rec["owner"] != owner:
                return err("NotDisplayOwner")
            return ok()
        return err("NotDisplayOwner")

    def _validate_cap_record(self, c: dict[str, Any]) -> Result:
        if c["revoked"]:
            return err("Revoked")
        if self.clock >= c["expires_at"]:
            return err("Expired")
        if c["depth"] == 0 or rights_empty(c["rights"]):
            return err("CapabilityNotFound")
        return ok()

    def _validate_cap_lineage(self, c: dict[str, Any]) -> Result:
        current = c
        seen = set()
        while True:
            if current["id"] in seen:
                return err("CapabilityLineage")
            seen.add(current["id"])
            r = self._validate_cap_record(current)
            if not r.ok:
                return r
            r = self.require_live_session(current["holder"])
            if not r.ok:
                return r
            r = self.require_live_session(current["issuer"])
            if not r.ok:
                return r
            if current["parent"] is not None:
                pi = self.find_cap_index(current["parent"])
                if pi is None:
                    return err("CapabilityNotFound")
                current = self.caps[pi]
            else:
                break
        return ok()

    def _authorize_cap(self, c: dict[str, Any], right: str) -> Result:
        r = self._validate_cap_lineage(c)
        if not r.ok:
            return r
        if not rights_has(c["rights"], right):
            return err("RightMissing")
        di = self.display_record_for_handle(c["display"])
        if di is None:
            return err("StaleDisplay")
        rec = self.displays[di]
        if rec["state"] == "Owned":
            if c["parent"] is None and rec["owner"] != c["issuer"]:
                return err("NotDisplayOwner")
            return ok(c["display"])
        return err("StaleDisplay")

    def _revoke_session_capabilities(self, session: int, display: tuple[int, int] | None) -> None:
        for c in self.caps:
            targets_display = display is not None and c["display"] == display
            if c["holder"] == session or c["issuer"] == session or targets_display:
                c["revoked"] = True
        changed = True
        while changed:
            changed = False
            for c in self.caps:
                if not c["revoked"] and c["parent"] is not None:
                    if self._cap_is_revoked(c["parent"]):
                        c["revoked"] = True
                        changed = True

    def _mark_session_failed(self, si: int, display: tuple[int, int] | None, reason: str) -> None:
        session = self.sessions[si]["id"]
        self._revoke_session_capabilities(session, display)
        self.sessions[si]["state"] = f"Failed:{reason}"

    # ---- operations -----------------------------------------------------
    def tick(self) -> Result:
        if self.clock == U64_MAX:
            return err("ClockOverflow")
        self.clock += 1
        return ok(None)

    def advance(self, ticks: int) -> Result:
        if ticks > U64_MAX - self.clock:
            return err("ClockOverflow")
        self.clock += ticks
        return ok(None)

    def fail_next_display_start(self, session: int) -> Result:
        self.fail_start_once = session
        return ok(None)

    def fail_next_teardown(self, session: int) -> Result:
        self.fail_teardown_once = session
        return ok(None)

    def create_session(self, kind: str) -> Result:
        if self.active_session_count() >= self.config["max_sessions"]:
            return err("SessionLimit")
        if self.typed_generation and self.next_session == U64_MAX:
            return err("GenerationExhausted")
        main_di = None
        if kind == "Human":
            di = self.find_display_index(self.config["main_display"])
            if di is None:
                return err("DisplayNotFound")
            rec = self.displays[di]
            if rec["state"] == "Free":
                if self.typed_generation and rec["generation"] == U64_MAX:
                    return err("GenerationExhausted")
                main_di = di
            else:
                return err("MainDisplayInUse")
        if len(self.sessions) >= self.session_capacity():
            self._reclaim_sessions()
        if len(self.sessions) >= self.session_capacity():
            return err("SessionLimit")
        sid = self.next_session
        display = None
        if main_di is not None:
            rec = self.displays[main_di]
            r = self._next_generation(rec["generation"])
            if not r.ok:
                return r
            generation = r.value
            rec["generation"] = generation
            rec["state"] = "Owned"
            rec["owner"] = sid
            display = (rec["number"], generation)
        self.next_session += 1
        self.sessions.append(
            {
                "id": sid,
                "kind": kind,
                "state": "Live",
                "display": display,
                "memory_units": 0,
            }
        )
        return ok(sid)

    def open_display(self, session: int) -> Result:
        r = self.require_live_session(session)
        if not r.ok:
            return r
        si = r.value
        if self.sessions[si]["display"] is not None:
            return err("DisplayAlreadyOpen")
        free_di = None
        for offset in range(self.config["max_displays"]):
            number = self.config["first_agent_display"] + offset
            di = self.find_display_index(number)
            if di is None:
                continue
            if self.displays[di]["state"] == "Free" and free_di is None:
                free_di = di
        if free_di is None:
            return err("DisplayLimit")
        cost = self.config["display_memory_units"]
        if (
            self.memory_used > self.config["memory_budget_units"]
            or cost > self.config["memory_budget_units"] - self.memory_used
        ):
            return err("MemoryBudgetExceeded")
        if self.typed_generation and self.displays[free_di]["generation"] == U64_MAX:
            return err("GenerationExhausted")
        faulted = False
        if self.fail_start_once is not None and self.fail_start_once == session:
            faulted = True
            self.fail_start_once = None
        if faulted:
            self._mark_session_failed(si, None, "DisplayStartFailed")
            return err("DisplayStartFailed")
        rec = self.displays[free_di]
        r = self._next_generation(rec["generation"])
        if not r.ok:
            return r
        generation = r.value
        rec["generation"] = generation
        rec["state"] = "Owned"
        rec["owner"] = session
        self.memory_used += cost
        display = (rec["number"], generation)
        self.sessions[si]["display"] = display
        self.sessions[si]["memory_units"] = cost
        return ok(display)

    def close_session(self, actor: int, target: int) -> Result:
        ti = self.find_session_index(target)
        if ti is None:
            if self._is_reclaimed_closed(target):
                return err("AlreadyClosed")
            return err("SessionNotFound")
        if self.sessions[ti]["state"] == "Closed":
            return err("AlreadyClosed")
        # Live or Failed target is allowed.
        if actor != target:
            r = self.require_live_session(actor)
            if not r.ok:
                return r
            ai = r.value
            if self.sessions[ai]["kind"] != "Human":
                return err("NotAuthorized")
            if self.sessions[ti]["kind"] == "Human":
                return err("NotAuthorized")
        display = self.sessions[ti]["display"]
        di = None
        if display is not None:
            di = self.find_display_index(display[0])
            if di is None:
                return err("DisplayNotFound")
        self._revoke_session_capabilities(target, display)
        if display is not None:
            faulted = False
            if self.fail_teardown_once is not None and self.fail_teardown_once == target:
                faulted = True
                self.fail_teardown_once = None
            if faulted:
                rec = self.displays[di]
                rec["state"] = "Held"
                rec["owner"] = target
                self.sessions[ti]["state"] = "Failed:TeardownIncomplete"
                return err("TeardownIncomplete")
            if display[0] != self.config["main_display"]:
                units = self.sessions[ti]["memory_units"]
                if self.memory_used >= units:
                    self.memory_used -= units
                else:
                    self.memory_used = 0
                self.sessions[ti]["memory_units"] = 0
            rec = self.displays[di]
            rec["state"] = "Free"
            rec["owner"] = None
            self.sessions[ti]["display"] = None
        self.sessions[ti]["state"] = "Closed"
        return ok(None)

    def grant(
        self,
        owner: int,
        target: int,
        display: tuple[int, int],
        rights: Any,
        ttl: int,
    ) -> Result:
        rights = rights_mask(rights)
        r = self.require_live_session(owner)
        if not r.ok:
            return r
        r = self._validate_display_owner(owner, display)
        if not r.ok:
            return r
        r = self.require_live_session(target)
        if not r.ok:
            return r
        if target == owner:
            return err("InvalidTarget")
        if rights_empty(rights):
            return err("InvalidRights")
        r = self._checked_expiry(ttl)
        if not r.ok:
            return r
        expires_at = r.value
        if self.config["max_delegation_depth"] == 0:
            return err("DelegationDepthExceeded")
        if self.active_capability_count() >= self.config["max_capabilities"]:
            return err("CapabilityLimit")
        if self.typed_generation and self.next_cap == U64_MAX:
            return err("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity():
            if self.is_ready_guest:
                if not self._reclaim_one_capability(self.clock):
                    return err("CapabilityLimit")
            elif self.is_quota_guest:
                self._reclaim_caps(self.clock)
        if len(self.caps) >= self.cap_capacity():
            return err("CapabilityLimit")
        cid = self.next_cap
        self.next_cap += 1
        self.caps.append(
            {
                "id": cid,
                "parent": None,
                "issuer": owner,
                "holder": target,
                "display": display,
                "rights": rights,
                "depth": 1,
                "created_at": self.clock,
                "expires_at": expires_at,
                "revoked": False,
            }
        )
        return ok(cid)

    def delegate(
        self,
        actor: int,
        parent: int,
        target: int,
        rights: Any,
        ttl: int,
    ) -> Result:
        rights = rights_mask(rights)
        r = self.require_live_session(actor)
        if not r.ok:
            return r
        pi = self.find_cap_index(parent)
        if pi is None:
            return err(self._missing_cap_failure(actor, parent))
        pcap = self.caps[pi]
        if pcap["holder"] != actor:
            return err("WrongHolder")
        r = self._authorize_cap(pcap, "delegate")
        if not r.ok:
            return r
        r = self.require_live_session(target)
        if not r.ok:
            return r
        if target == actor:
            return err("InvalidTarget")
        if rights_empty(rights):
            return err("InvalidRights")
        if not rights_subset(rights, pcap["rights"]):
            return err("RightsEscalation")
        if pcap["depth"] >= self.config["max_delegation_depth"]:
            return err("DelegationDepthExceeded")
        depth = pcap["depth"] + 1
        r = self._checked_expiry(ttl)
        if not r.ok:
            return r
        requested_expiry = r.value
        expires_at = min(requested_expiry, pcap["expires_at"])
        if self.active_capability_count() >= self.config["max_capabilities"]:
            return err("CapabilityLimit")
        if self.typed_generation and self.next_cap == U64_MAX:
            return err("GenerationExhausted")
        if len(self.caps) >= self.cap_capacity():
            if self.is_ready_guest:
                if not self._reclaim_one_capability(self.clock):
                    return err("CapabilityLimit")
            elif self.is_quota_guest:
                self._reclaim_caps(self.clock)
        if len(self.caps) >= self.cap_capacity():
            return err("CapabilityLimit")
        cid = self.next_cap
        self.next_cap += 1
        self.caps.append(
            {
                "id": cid,
                "parent": parent,
                "issuer": actor,
                "holder": target,
                "display": pcap["display"],
                "rights": rights,
                "depth": depth,
                "created_at": self.clock,
                "expires_at": expires_at,
                "revoked": False,
            }
        )
        return ok(cid)

    def revoke(self, actor: int, cap: int) -> Result:
        r = self.require_live_session(actor)
        if not r.ok:
            return r
        ci = self.find_cap_index(cap)
        if ci is None:
            return err(self._missing_revoke_failure(cap))
        c = self.caps[ci]
        if c["revoked"]:
            return err("AlreadyRevoked")
        authorized = (
            actor == c["holder"]
            or actor == c["issuer"]
            or self._is_display_owner_actor(actor, c["display"])
        )
        if not authorized:
            return err("NotAuthorized")
        self.caps[ci]["revoked"] = True
        total = 1
        changed = True
        while changed:
            changed = False
            for rec in self.caps:
                if not rec["revoked"] and rec["parent"] is not None:
                    if self._cap_is_revoked(rec["parent"]):
                        rec["revoked"] = True
                        total += 1
                        changed = True
        return ok(total)

    def check(self, actor: int, display: tuple[int, int], right: str) -> Result:
        assert right in RIGHT_NAMES
        r = self.require_live_session(actor)
        if not r.ok:
            return r
        di = self.find_display_index(display[0])
        if di is None:
            return err("DisplayNotFound")
        rec = self.displays[di]
        if rec["generation"] != display[1]:
            return err("StaleDisplay")
        if rec["state"] == "Free":
            return err("StaleDisplay")
        if rec["state"] == "Owned" and rec["owner"] == actor:
            return ok(None)
        first_error = None
        for c in self.caps:
            if c["holder"] == actor and c["display"] == display:
                r = self._authorize_cap(c, right)
                if r.ok:
                    return ok(None)
                if first_error is None:
                    first_error = r.error
        if first_error is not None:
            return err(first_error)
        return err("AccessDenied")

    def use_capability(self, actor: int, cap: int, right: str) -> Result:
        assert right in RIGHT_NAMES
        r = self.require_live_session(actor)
        if not r.ok:
            return r
        ci = self.find_cap_index(cap)
        if ci is None:
            return err(self._missing_cap_failure(actor, cap))
        c = self.caps[ci]
        if c["holder"] != actor:
            return err("WrongHolder")
        return self._authorize_cap(c, right)

    # ---- generic apply for action dictionaries --------------------------
    def apply(self, action: dict[str, Any]) -> Result:
        op = action["op"]
        if op == "now":
            return self.now()
        if op == "session":
            return self.session(action["id"])
        if op == "session_state":
            return self.session_state(action["id"])
        if op == "display_of":
            return self.display_of(action["id"])
        if op == "display_status":
            d = action["display"]
            return self.display_status((d[0], d[1]))
        if op == "memory_used":
            return self.memory_used_q()
        if op == "capability":
            return self.capability(action["id"])
        if op == "capabilities_of":
            return self.capabilities_of(action["holder"])
        if op == "active_capabilities":
            return self.active_capabilities()
        if op == "active_sessions":
            return self.active_sessions()
        if op == "active_displays":
            return self.active_displays()
        if op == "audit":
            return self.audit()
        if op == "tick":
            return self.tick()
        if op == "advance":
            return self.advance(action["ticks"])
        if op == "fail_next_display_start":
            return self.fail_next_display_start(action["session"])
        if op == "fail_next_teardown":
            return self.fail_next_teardown(action["session"])
        if op == "create_session":
            return self.create_session(action["kind"])
        if op == "open_display":
            return self.open_display(action["session"])
        if op == "close_session":
            return self.close_session(action["actor"], action["target"])
        if op == "grant":
            d = action["display"]
            return self.grant(
                action["owner"],
                action["target"],
                (d[0], d[1]),
                action["rights"],
                action["ttl"],
            )
        if op == "delegate":
            return self.delegate(
                action["actor"],
                action["parent"],
                action["target"],
                action["rights"],
                action["ttl"],
            )
        if op == "revoke":
            return self.revoke(action["actor"], action["cap"])
        if op == "check":
            d = action["display"]
            return self.check(action["actor"], (d[0], d[1]), action["right"])
        if op == "use_capability":
            return self.use_capability(action["actor"], action["cap"], action["right"])
        raise ValueError(f"unknown action op {op!r}")


MUTATIONS = {
    "tick",
    "advance",
    "fail_next_display_start",
    "fail_next_teardown",
    "create_session",
    "open_display",
    "close_session",
    "grant",
    "delegate",
    "revoke",
    "use_capability",
    "check",
}

# Errors that intentionally mutate state (fault injection paths).
MUTATING_ERRORS = {"TeardownIncomplete", "DisplayStartFailed"}


def apply_action(model: Model, action: dict[str, Any]) -> tuple[Result, bool]:
    """Apply one action and report whether denial poststate held."""
    before = model.key()
    result = model.apply(action)
    poststate_ok = True
    if action["op"] in MUTATIONS and not result.ok:
        if result.error not in MUTATING_ERRORS:
            poststate_ok = model.key() == before
    return result, poststate_ok
